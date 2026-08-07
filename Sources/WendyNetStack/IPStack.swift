/// The top-level packet dispatcher for this stack.
///
/// `IPStack` owns every live `TCPConnection` (Tasks 4, 7-10), keyed by the
/// full 4-tuple (source address/port, destination address/port) — a key
/// `TCPConnection` itself has no notion of, since it only ever learns
/// `localPort`/`remotePort` from the first SYN it receives and has no IP
/// address fields at all (see that type's doc comments). Callers hand raw IP
/// packets to `receive(_:)` one at a time; this type parses the IPv4 header,
/// dispatches by protocol number to either the right `TCPConnection`
/// (creating one on an inbound SYN to a previously-unseen 4-tuple) or the
/// UDP datagram handler, and wraps whatever response segments come back into
/// full outbound IP packets.
///
/// This stack's whole purpose (per the design doc) is terminating inbound
/// connections that the OS's packet-tunnel routing has already addressed to
/// a mesh virtual IP — there is no shared multi-listener model to gate
/// against, so unlike a general-purpose TCP/IP stack, this type does not
/// maintain a "listening port" registry: *any* inbound SYN to an unseen
/// 4-tuple is treated as implicitly valid and gets a new `TCPConnection`.
///
/// Modeled as an actor because `connections` (and the two handler closures)
/// are mutated by `receive(_:)`, `onNewTCPConnection(_:)`, and
/// `onNewUDPDatagram(_:)`, which may all be called from different concurrent
/// contexts (e.g. packets arriving while a handler is being (re)installed).
public actor IPStack {
    /// The full 4-tuple identifying one TCP connection, from the perspective
    /// of the *inbound* packet's own addressing (i.e. "source" is whoever
    /// sent this packet, not necessarily this stack's own local endpoint).
    /// `TCPConnection` has no IP-address identity of its own, so `IPStack`
    /// must own this key itself.
    ///
    /// Manually `Hashable`/`Equatable` rather than relying on synthesis,
    /// since `(UInt8, UInt8, UInt8, UInt8)` tuples don't conform to either
    /// protocol on their own.
    private struct FourTuple: Hashable {
        var sourceAddress: (UInt8, UInt8, UInt8, UInt8)
        var sourcePort: UInt16
        var destinationAddress: (UInt8, UInt8, UInt8, UInt8)
        var destinationPort: UInt16

        static func == (lhs: FourTuple, rhs: FourTuple) -> Bool {
            lhs.sourceAddress == rhs.sourceAddress
                && lhs.sourcePort == rhs.sourcePort
                && lhs.destinationAddress == rhs.destinationAddress
                && lhs.destinationPort == rhs.destinationPort
        }

        func hash(into hasher: inout Hasher) {
            hasher.combine(sourceAddress.0)
            hasher.combine(sourceAddress.1)
            hasher.combine(sourceAddress.2)
            hasher.combine(sourceAddress.3)
            hasher.combine(sourcePort)
            hasher.combine(destinationAddress.0)
            hasher.combine(destinationAddress.1)
            hasher.combine(destinationAddress.2)
            hasher.combine(destinationAddress.3)
            hasher.combine(destinationPort)
        }
    }

    /// Every live `TCPConnection`, keyed by its 4-tuple. Entries are never
    /// removed by this task's scope (reaping connections that reach
    /// `.closed` is explicitly out of scope — see the brief).
    private var connections: [FourTuple: TCPConnection] = [:]

    /// Installed via `onNewTCPConnection(_:)`; fired exactly once per newly
    /// created `TCPConnection` (i.e. once per previously-unseen 4-tuple's
    /// first inbound SYN), never for a segment dispatched to an
    /// already-existing connection.
    private var newTCPConnectionHandler: (@Sendable (TCPConnection) async -> Void)?

    /// Installed via `onNewUDPDatagram(_:)`; fired once per inbound UDP
    /// datagram, since (unlike TCP) UDP has no connection state for this
    /// stack to own.
    private var newUDPDatagramHandler:
        (
            @Sendable (
                _ payload: [UInt8],
                _ sourceAddress: (UInt8, UInt8, UInt8, UInt8),
                _ sourcePort: UInt16,
                _ destinationAddress: (UInt8, UInt8, UInt8, UInt8),
                _ destinationPort: UInt16
            ) async -> Void
        )?

    /// The next initial send sequence number this stack will hand to a newly
    /// created `TCPConnection` (RFC 793 §3.3's "initial sequence number
    /// selection", which `TCPConnection` itself deliberately doesn't
    /// generate — see its `init`). A plain incrementing counter, rather than
    /// something derived from a real clock, is a deliberate simplification
    /// this stack doesn't currently need to improve on: nothing downstream
    /// depends on ISS unpredictability, and a counter keeps this type's
    /// behavior fully deterministic and easy to test.
    private var nextInitialSequenceNumberValue: UInt32 = 1000

    public init() {}

    /// Installs `handler`, replacing whatever handler (if any) was
    /// previously installed.
    public func onNewTCPConnection(_ handler: @escaping @Sendable (TCPConnection) async -> Void) {
        newTCPConnectionHandler = handler
    }

    /// Installs `handler`, replacing whatever handler (if any) was
    /// previously installed.
    ///
    /// The brief's interface list names this handler's payload type
    /// `UDPDatagram`, but Task 2 deliberately never created that type (only
    /// `UDPHeader` exists) — this signature instead hands back the raw
    /// payload bytes plus the full 4-tuple (all four addresses/ports, both
    /// directions), which is what a caller actually needs to build a reply
    /// via `sendUDP(_:from:to:)`.
    public func onNewUDPDatagram(
        _ handler: @escaping @Sendable (
            _ payload: [UInt8],
            _ sourceAddress: (UInt8, UInt8, UInt8, UInt8),
            _ sourcePort: UInt16,
            _ destinationAddress: (UInt8, UInt8, UInt8, UInt8),
            _ destinationPort: UInt16
        ) async -> Void
    ) {
        newUDPDatagramHandler = handler
    }

    /// Processes one raw inbound IP packet, returning zero or more raw
    /// outbound IP packets to send back.
    ///
    /// Never throws: every parsing error (a malformed/truncated IPv4
    /// header, TCP header, or UDP header) is caught and treated as "drop
    /// this packet" — silently returning `[]`, firing no handler — since a
    /// single malformed packet from a buggy or hostile peer must never take
    /// down the whole tunnel.
    public func receive(_ packet: [UInt8]) async -> [[UInt8]] {
        guard let ipHeader = try? packet.withSpan({ span in try IPv4Header.parse(span) }) else {
            return []
        }

        let ipHeaderLength = Int(ipHeader.ihl) * 4
        guard packet.count >= ipHeaderLength else { return [] }
        let ipPayload = Array(packet[ipHeaderLength...])

        switch ipHeader.protocolNumber {
        case 6:  // TCP
            return await handleInboundTCP(ipHeader: ipHeader, ipPayload: ipPayload)
        case 17:  // UDP
            await handleInboundUDP(ipHeader: ipHeader, ipPayload: ipPayload)
            return []
        default:
            // Unsupported/unrecognized upper-layer protocol: nothing to
            // dispatch to, and no test in this task's scope exercises
            // anything beyond TCP/UDP.
            return []
        }
    }

    /// Builds a full outbound IP+UDP packet carrying `payload`, for a caller
    /// (installed via `onNewUDPDatagram(_:)`) replying to a datagram it
    /// received.
    public func sendUDP(
        _ payload: [UInt8],
        from: (address: (UInt8, UInt8, UInt8, UInt8), port: UInt16),
        to: (address: (UInt8, UInt8, UInt8, UInt8), port: UInt16)
    ) -> [UInt8] {
        let udpBytes = UDPHeader.buildSegment(
            sourcePort: from.port,
            destinationPort: to.port,
            payload: payload,
            sourceAddress: from.address,
            destinationAddress: to.address
        )
        let ipHeader = IPv4Header(
            totalLength: UInt16(20 + udpBytes.count),
            ttl: 64,
            protocolNumber: 17,
            sourceAddress: from.address,
            destinationAddress: to.address
        )
        return ipHeader.serialize(payloadLength: udpBytes.count) + udpBytes
    }

    /// Parses `ipPayload` as a TCP segment, dispatches it to the right
    /// `TCPConnection` (looking one up by 4-tuple, or creating a new one if
    /// this is a SYN to a previously-unseen 4-tuple), and wraps whatever
    /// control response segments come back into full outbound IP+TCP
    /// packets. Drops (returns `[]`) on a malformed TCP header, or on a
    /// non-SYN segment addressed to a 4-tuple with no existing connection —
    /// there is nothing to dispatch a stray data/ACK/FIN/RST segment to in
    /// that case.
    private func handleInboundTCP(ipHeader: IPv4Header, ipPayload: [UInt8]) async -> [[UInt8]] {
        guard let tcpHeader = try? ipPayload.withSpan({ span in try TCPHeader.parse(span) }) else {
            return []
        }

        // RFC 793 §3.1's checksum is mandatory for TCP. `TCPHeader.parse`
        // deliberately doesn't validate it — validation needs the
        // pseudo-header's source/destination addresses, which aren't part of
        // the TCP bytes — so this, the layer that *has* those addresses, is
        // where it has to happen. Dropped exactly like any other malformed
        // packet: silently, with no handler fired.
        guard Self.transportChecksumIsValid(
            ipPayload,
            protocolNumber: 6,
            sourceAddress: ipHeader.sourceAddress,
            destinationAddress: ipHeader.destinationAddress
        ) else {
            return []
        }

        // Recomputed directly from the wire bytes (not from
        // `tcpHeader.dataOffset`, a value `TCPHeader` derives from
        // *round-tripping* its own parsed `options` back through
        // `TCPOptions.encode()`) so that an option kind `TCPOptions.parse`
        // skipped over (unrecognized, and so not preserved in `options`)
        // can't cause this slice to start too early and misread trailing
        // option/padding bytes as payload.
        let tcpHeaderLength = Int(ipPayload[12] >> 4) * 4
        let tcpPayload = tcpHeaderLength < ipPayload.count ? Array(ipPayload[tcpHeaderLength...]) : []

        let key = FourTuple(
            sourceAddress: ipHeader.sourceAddress,
            sourcePort: tcpHeader.sourcePort,
            destinationAddress: ipHeader.destinationAddress,
            destinationPort: tcpHeader.destinationPort
        )

        let connection: TCPConnection
        if let existing = connections[key] {
            connection = existing
        } else if tcpHeader.flags.contains(.syn) {
            let newConnection = TCPConnection(localISS: nextInitialSequenceNumber())
            connections[key] = newConnection
            connection = newConnection
            if let newTCPConnectionHandler {
                await newTCPConnectionHandler(newConnection)
            }
        } else {
            // No existing connection, and this isn't a SYN that could start
            // one: nothing to dispatch this segment to.
            return []
        }

        let responseHeaders = await connection.receive(tcpHeader, payload: tcpPayload)
        guard !responseHeaders.isEmpty else { return [] }

        // Every response `TCPConnection.receive(_:payload:)` returns already
        // has its own source/destination *ports* swapped relative to the
        // inbound segment (it builds replies from `segment.destinationPort`/
        // `segment.sourcePort`) — but `TCPConnection` has no IP-address
        // fields at all, so the reply's *addresses* have to be swapped here:
        // the reply's source address is the inbound packet's destination
        // address, and vice versa.
        let replySourceAddress = ipHeader.destinationAddress
        let replyDestinationAddress = ipHeader.sourceAddress

        return responseHeaders.map { header in
            let tcpBytes = header.serialize(payload: [], sourceAddress: replySourceAddress, destinationAddress: replyDestinationAddress)
            let ipReply = IPv4Header(
                totalLength: UInt16(20 + tcpBytes.count),
                ttl: 64,
                protocolNumber: 6,
                sourceAddress: replySourceAddress,
                destinationAddress: replyDestinationAddress
            )
            return ipReply.serialize(payloadLength: tcpBytes.count) + tcpBytes
        }
    }

    /// Parses `ipPayload` as a UDP datagram and fires `onNewUDPDatagram`'s
    /// handler with its payload and the full 4-tuple. Drops (does nothing)
    /// on a malformed UDP header.
    private func handleInboundUDP(ipHeader: IPv4Header, ipPayload: [UInt8]) async {
        guard let udpHeader = try? ipPayload.withSpan({ span in try UDPHeader.parse(span) }) else {
            return
        }

        // RFC 768: for IPv4/UDP a checksum field of `0` means "no checksum
        // was computed", not "the checksum is zero" — a sender that opts out
        // must not have its datagrams dropped as corrupt. (A genuinely
        // computed zero goes on the wire as all-ones instead, which is
        // exactly what frees `0` to carry this meaning; see
        // `UDPHeader.buildSegment`.) Any other value is validated.
        if udpHeader.checksum != 0 {
            guard Self.transportChecksumIsValid(
                ipPayload,
                protocolNumber: 17,
                sourceAddress: ipHeader.sourceAddress,
                destinationAddress: ipHeader.destinationAddress
            ) else {
                return
            }
        }

        guard let newUDPDatagramHandler else { return }

        let payload = ipPayload.count > 8 ? Array(ipPayload[8...]) : []
        await newUDPDatagramHandler(
            payload,
            ipHeader.sourceAddress,
            udpHeader.sourcePort,
            ipHeader.destinationAddress,
            udpHeader.destinationPort
        )
    }

    /// Whether `segment`'s own checksum field validates against its contents
    /// and the RFC 793 §3.1 / RFC 768 pseudo-header (source address,
    /// destination address, a zero byte, the protocol number, and the
    /// transport length).
    ///
    /// The check is the standard ones'-complement one: summing every 16-bit
    /// word of the pseudo-header and the segment — checksum field included,
    /// exactly as received — must yield `0xFFFF`. That's the same arithmetic
    /// `TCPHeader.serialize`/`UDPHeader.buildSegment` use to *produce* the
    /// value, just run in the verifying direction, which is why every packet
    /// those methods build passes here by construction.
    ///
    /// `segment.count` is used as the pseudo-header's transport length, to
    /// match what those two serializers put there. That means a link layer
    /// which pads the frame beyond the IP header's `totalLength` would make
    /// this fail; trimming the upper-layer payload to `totalLength` is a
    /// separate (and separately tracked) gap in `receive(_:)`.
    private static func transportChecksumIsValid(
        _ segment: [UInt8],
        protocolNumber: UInt8,
        sourceAddress: (UInt8, UInt8, UInt8, UInt8),
        destinationAddress: (UInt8, UInt8, UInt8, UInt8)
    ) -> Bool {
        var sum: UInt32 = 0

        sum += UInt32(sourceAddress.0) << 8 | UInt32(sourceAddress.1)
        sum += UInt32(sourceAddress.2) << 8 | UInt32(sourceAddress.3)
        sum += UInt32(destinationAddress.0) << 8 | UInt32(destinationAddress.1)
        sum += UInt32(destinationAddress.2) << 8 | UInt32(destinationAddress.3)
        sum += UInt32(protocolNumber)  // zero byte + protocol number
        sum += UInt32(segment.count)

        var i = 0
        while i + 1 < segment.count {
            sum += UInt32(segment[i]) << 8 | UInt32(segment[i + 1])
            i += 2
        }
        if i < segment.count {
            // Odd trailing byte: padded with a zero low byte, matching how
            // both serializers handle it.
            sum += UInt32(segment[i]) << 8
        }

        while sum > 0xFFFF {
            sum = (sum & 0xFFFF) + (sum >> 16)
        }
        return sum == 0xFFFF
    }

    /// Hands out a fresh initial send sequence number for a newly created
    /// `TCPConnection` — see `nextInitialSequenceNumberValue`'s doc comment.
    private func nextInitialSequenceNumber() -> TCPSequenceNumber {
        let value = nextInitialSequenceNumberValue
        nextInitialSequenceNumberValue &+= 10_000
        return TCPSequenceNumber(value)
    }
}
