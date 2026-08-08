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
/// Traffic this stack originates rather than answers — application data,
/// a close, and the retransmissions a real timer drives — goes out through
/// `sendTCP(_:on:)`, `closeTCP(on:)` and `advanceTime(by:on:)`, each taking
/// a `TCPConnection` this stack handed to an `onNewTCPConnection(_:)`
/// handler and returning the same `[[UInt8]]` of ready-to-transmit IP
/// packets that `receive(_:)` does. `TCPConnection` itself has no IP-address
/// identity, so those addresses can only come from here.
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

    /// How many segments this stack has already taken off each connection's
    /// `outboundPackets` stream.
    ///
    /// `TCPConnection` no longer *returns* the segments an action produced —
    /// they all leave through one `AsyncStream` — but every method on this
    /// type still hands its caller the concrete `[[UInt8]]` a single action
    /// produced, so this stack has to take exactly the segments that action
    /// emitted and no more. An `AsyncStream` can't report "nothing further is
    /// buffered" (its `next()` would simply suspend), so the count comes from
    /// the connection's own monotonic `outboundSegmentsEmitted` and this
    /// watermark records how much of it has already been consumed here.
    ///
    /// Transitional: Task 15 restructures this type to consume each
    /// connection's stream continuously, at which point both this dictionary
    /// and `TCPConnection.outboundSegmentsEmitted` go away.
    private var drainedOutboundCounts: [FourTuple: Int] = [:]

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

        // Processing an inbound segment produces control segments
        // (ACK/SYN-ACK/RST) and, often, real data segments too — a
        // retransmission, a fast retransmit, previously-buffered `write()`
        // data that a newly-reopened window finally admits, or the FIN of a
        // close that was waiting on that window. All of them arrive on the
        // one `outboundPackets` stream, in the order the state machine
        // produced them, so a single drain now covers what used to need both
        // a return value and a separate `drainPendingOutbound()` call (the
        // omission of which stranded every data segment inside the
        // connection forever).
        await connection.receive(tcpHeader, payload: tcpPayload)

        return packets(for: await drainOutbound(from: connection, on: key), on: key)
    }

    /// Writes `data` to `connection` (previously handed to a handler
    /// installed via `onNewTCPConnection(_:)`) and returns the full outbound
    /// IP+TCP packets carrying it, ready for the caller's
    /// `packetFlow.writePackets` equivalent.
    ///
    /// Returns `[]` for a connection this stack doesn't own — there is no
    /// 4-tuple to address the packets with, and this stack deliberately has
    /// no way to invent one (it only ever terminates connections that
    /// arrived addressed to it).
    public func sendTCP(_ data: [UInt8], on connection: TCPConnection) async -> [[UInt8]] {
        guard let key = fourTuple(for: connection) else { return [] }
        await connection.write(data)
        return packets(for: await drainOutbound(from: connection, on: key), on: key)
    }

    /// Closes `connection` (RFC 793 §3.5's CLOSE) and returns the resulting
    /// outbound packets. The FIN may not be among them: if the send window
    /// can't yet admit everything `write()` accepted, `TCPConnection` holds
    /// the close pending and releases the FIN once a later inbound ACK
    /// drains the buffer — at which point it comes out of `receive(_:)` (or
    /// `outboundPackets(for:)`) like any other side-effect segment.
    ///
    /// When the FIN *does* come back immediately, it is now correctly ordered
    /// after whatever data the same `close()` call flushed: both come off one
    /// stream in production order, where this method used to serialize
    /// `close()`'s FIN ahead of `drainPendingOutbound()`'s data and so put the
    /// FIN on the wire before the bytes it sequence-follows.
    public func closeTCP(on connection: TCPConnection) async -> [[UInt8]] {
        guard let key = fourTuple(for: connection) else { return [] }
        await connection.close()
        return packets(for: await drainOutbound(from: connection, on: key), on: key)
    }

    /// Advances `connection`'s notion of elapsed time — the hook a caller's
    /// real timer drives — and returns whatever that produces as outbound
    /// packets: a retransmission of the oldest unacknowledged segment
    /// (RFC 6298 §5.4), or nothing at all if nothing is overdue.
    public func advanceTime(by duration: Duration, on connection: TCPConnection) async -> [[UInt8]] {
        guard let key = fourTuple(for: connection) else { return [] }
        await connection.advanceTime(by: duration)
        return packets(for: await drainOutbound(from: connection, on: key), on: key)
    }

    /// Serializes whatever `connection` has emitted since this stack last
    /// drained it, without driving it further. Rarely needed —
    /// `receive(_:)`, `sendTCP(_:on:)`, `closeTCP(on:)` and
    /// `advanceTime(by:on:)` all drain as they go — but available for a
    /// caller that reaches a `TCPConnection`'s own API directly.
    public func outboundPackets(for connection: TCPConnection) async -> [[UInt8]] {
        guard let key = fourTuple(for: connection) else { return [] }
        return packets(for: await drainOutbound(from: connection, on: key), on: key)
    }

    /// Takes everything `connection` has yielded to its `outboundPackets`
    /// stream since this stack last drained it, and advances the watermark.
    ///
    /// Reads exactly `outboundSegmentsEmitted - alreadyDrained` elements, a
    /// count that is by construction already buffered: `TCPConnection` is an
    /// actor and yields synchronously, so every segment an action produced is
    /// in the stream before the `await` on that action returns here. That is
    /// what keeps this drain from blocking on a stream that has no way to say
    /// "nothing more right now" — each `next()` below has a value waiting for
    /// it and returns promptly.
    ///
    /// The watermark is advanced to `emitted` *before* the first `next()`,
    /// not after the loop. "Promptly" above is not "synchronously": `next()`
    /// is a nonisolated `async` function, so awaiting it always hops off
    /// `IPStack`'s isolation (SE-0338) even when the value it returns was
    /// already buffered — it is a real suspension point, just one the
    /// runtime resumes immediately once scheduled. Two concurrent entry points on the same
    /// connection (say `receive(_:)` and `sendTCP(_:on:)`) can therefore
    /// interleave inside this loop; if both observed the same stale
    /// watermark, both would reserve the same elements, one would consume the
    /// other's, and the loser would suspend on a `next()` that nothing is
    /// going to satisfy — a hang, in a method the pre-stream
    /// `drainPendingOutbound()` made atomic with a single synchronous array
    /// swap. Reserving the range up front cannot prevent two racing callers
    /// from splitting a batch between them, but it does bound the damage to
    /// that mis-attribution: no caller ever waits for an element another one
    /// already took.
    private func drainOutbound(from connection: TCPConnection, on key: FourTuple) async -> [TCPOutboundSegment] {
        let emitted = await connection.outboundSegmentsEmitted
        let alreadyDrained = drainedOutboundCounts[key] ?? 0
        guard emitted > alreadyDrained else { return [] }
        drainedOutboundCounts[key] = emitted

        var iterator = connection.outboundPackets.makeAsyncIterator()
        var segments: [TCPOutboundSegment] = []
        for _ in 0..<(emitted - alreadyDrained) {
            guard let next = await iterator.next() else { break }
            segments.append(next)
        }
        return segments
    }

    /// The 4-tuple `connection` is filed under, or `nil` if this stack
    /// doesn't own it. Identity comparison (`===`) is exact here:
    /// `TCPConnection` is an actor, and every entry in `connections` was
    /// created by this stack itself.
    private func fourTuple(for connection: TCPConnection) -> FourTuple? {
        connections.first { $0.value === connection }?.key
    }

    /// Wraps `segments` into full outbound IP+TCP packets for the connection
    /// filed under `key`.
    ///
    /// Every header `TCPConnection` produces already has its source/
    /// destination *ports* swapped relative to the inbound direction (replies
    /// are built from `segment.destinationPort`/`segment.sourcePort`, and
    /// data segments from the `localPort`/`remotePort` learned the same way)
    /// — but `TCPConnection` has no IP-address fields at all, so the
    /// *addresses* have to come from here: outbound source is the 4-tuple's
    /// destination address (i.e. this stack's own), and vice versa.
    private func packets(for segments: [TCPOutboundSegment], on key: FourTuple) -> [[UInt8]] {
        let sourceAddress = key.destinationAddress
        let destinationAddress = key.sourceAddress

        return segments.map { segment in
            let tcpBytes = segment.header.serialize(
                payload: segment.payload,
                sourceAddress: sourceAddress,
                destinationAddress: destinationAddress
            )
            let ipHeader = IPv4Header(
                totalLength: UInt16(20 + tcpBytes.count),
                ttl: 64,
                protocolNumber: 6,
                sourceAddress: sourceAddress,
                destinationAddress: destinationAddress
            )
            return ipHeader.serialize(payloadLength: tcpBytes.count) + tcpBytes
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
