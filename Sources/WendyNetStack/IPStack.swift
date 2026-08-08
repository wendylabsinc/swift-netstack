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
/// UDP datagram handler.
///
/// Nothing an entry point drives is handed back through its return value.
/// Every raw IP packet this stack ever produces — an immediate SYN-ACK, a
/// retransmission a timer released, data a reopened window finally admitted,
/// a FIN that had been waiting on it — leaves through the single
/// `outboundPackets` stream, in one place, for one consumer (the Mesh VPN's
/// packet-tunnel provider, bridging it to `packetFlow.writePackets`).
///
/// Traffic this stack originates rather than answers — application data,
/// a close, and the retransmissions a real timer drives — goes in through
/// `sendTCP(_:on:)`, `closeTCP(on:)` and `advanceTime(by:on:)`, each taking
/// a `TCPConnection` this stack handed to an `onNewTCPConnection(_:)`
/// handler, and comes back out on `outboundPackets` exactly like everything
/// `receive(_:)` provokes. `TCPConnection` itself has no IP-address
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

    /// The bridge task for each live connection: one long-running `Task` per
    /// entry in `connections`, forwarding everything that connection puts on
    /// its own `outboundPackets` stream onto this stack's aggregate one,
    /// serialized into full IP+TCP packets addressed with its 4-tuple.
    ///
    /// Held rather than discarded so that connection eviction (out of scope
    /// here, tracked as I10) has something to cancel — nothing cancels these
    /// today. They are also what makes each connection's stream
    /// single-consumer, as `AsyncStream` requires: this bridge is the only
    /// reader of `connection.outboundPackets` for any connection this stack
    /// owns.
    private var outboundBridgeTasks: [FourTuple: Task<Void, Never>] = [:]

    /// Every raw IP packet this stack produces, from every connection it
    /// owns, in one place.
    ///
    /// Unbounded-buffered and deliberately never finished, for the same reason
    /// `TCPConnection.outboundPackets` never is: this stack has no terminal
    /// state, and can accept a brand-new connection at any time.
    ///
    /// **Single-consumer**, like any `AsyncStream`: a second concurrent
    /// iteration traps. **Ordering** is FIFO per connection — each connection
    /// has its own bridge task reading its own FIFO stream, so segments never
    /// overtake one another within a connection — but is arbitrary *between*
    /// connections, which is exactly as much as a packet-tunnel consumer needs
    /// (no TCP ordering guarantee spans two connections).
    ///
    /// `nonisolated` because it is an immutable, `Sendable` handle: reading it
    /// hands out the stream itself and needs no actor hop.
    public nonisolated let outboundPackets: AsyncStream<[UInt8]>

    /// The write end of `outboundPackets`. Private: only this stack's own
    /// bridge tasks may put a packet on it.
    private let outboundContinuation: AsyncStream<[UInt8]>.Continuation

    /// How many packets are committed to appear on `outboundPackets` over this
    /// stack's whole lifetime — the sum of every owned connection's own
    /// monotonic `outboundSegmentsEmitted`, since each of those segments
    /// becomes exactly one packet.
    ///
    /// Deliberately counts what the connections *produced*, not what the
    /// bridge tasks have *forwarded*. The bridges are asynchronous, so an
    /// action can return before any of its packets has reached the aggregate
    /// stream, and a forwarding counter would be racy to read; a production
    /// counter is exact the moment the action's `await` returns, because
    /// `TCPConnection` is an actor that yields synchronously. That makes this
    /// the sound basis for an in-module consumer (the test target) that needs
    /// to take exactly the packets one action provoked without risking a
    /// `next()` on a packet that will never come.
    ///
    /// Deliberately not `public`: this is an in-module seam, not API.
    ///
    /// **Sums only currently-owned connections.** `connections` never removes
    /// an entry today — reaping a connection that reaches `.closed` is
    /// explicitly out of scope (see `connections`' own doc comment and I10 in
    /// the final whole-branch review) — so this total is monotonic for as
    /// long as that stays true. Whichever future task adds eviction must not
    /// let a connection's contribution simply disappear from this sum on
    /// removal: a caller mid-wait on a delta computed before an eviction
    /// would see the total *decrease*, not just stop growing, which is exactly
    /// the negative-range crash `outboundSegments(from:whileRunning:)` in
    /// `AsyncStreamTestHelpers.swift` has no defense against.
    var outboundPacketsEmitted: Int {
        get async {
            var total = 0
            for connection in connections.values {
                total += await connection.outboundSegmentsEmitted
            }
            return total
        }
    }

    /// Installed via `onNewTCPConnection(_:)`; fired exactly once per newly
    /// created `TCPConnection` (i.e. once per previously-unseen 4-tuple's
    /// first inbound SYN), never for a segment dispatched to an
    /// already-existing connection.
    ///
    /// The handler receives the connection to read its `inbound` byte stream
    /// and call `write(_:)`/`close()` on — never to read its `outboundPackets`
    /// directly, which this stack's own bridge task is already draining (see
    /// that property's doc comment on `TCPConnection`); use this stack's own
    /// `outboundPackets` for the connection's serialized, addressed bytes.
    ///
    /// It also receives the *destination* address and port the inbound SYN was
    /// addressed to. `TCPConnection` deliberately has no IP-address identity of
    /// its own (see its doc comments), so this handler is the only place a
    /// caller can ever learn which endpoint a given connection was dialed to —
    /// which is exactly what a relay policy needs (the mesh VIP identifying the
    /// target device, and the service port on it). The *source* half of the
    /// 4-tuple is deliberately not passed: it is this connection's own local
    /// identity, of no use in deciding where to relay it.
    private var newTCPConnectionHandler:
        (
            @Sendable (
                _ connection: TCPConnection,
                _ destinationAddress: (UInt8, UInt8, UInt8, UInt8),
                _ destinationPort: UInt16
            ) async -> Void
        )?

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

    public init() {
        (outboundPackets, outboundContinuation) = AsyncStream<[UInt8]>.makeStream()
    }

    /// Stops the bridge tasks when the stack itself goes away.
    ///
    /// Releasing a `Task` handle does not stop the task, and these tasks are
    /// suspended on `next()` of a stream that is deliberately never finished —
    /// so without this they would sit there forever after their `IPStack` was
    /// gone, each keeping a whole `TCPConnection` alive with it. Cancellation
    /// is what actually ends them: `AsyncStream`'s iteration terminates on
    /// cancellation, the `for await` falls out, and the task completes.
    ///
    /// Distinct from the deferred connection-eviction work (I10), which is
    /// about retiring individual `.closed` connections while the stack keeps
    /// running; this is only the wholesale teardown at end of life.
    deinit {
        for task in outboundBridgeTasks.values {
            task.cancel()
        }
    }

    /// Installs `handler`, replacing whatever handler (if any) was
    /// previously installed.
    ///
    /// `destinationAddress`/`destinationPort` are the endpoint the inbound SYN
    /// was addressed to — see `newTCPConnectionHandler`'s doc comment for why
    /// only that half of the 4-tuple is passed.
    public func onNewTCPConnection(
        _ handler: @escaping @Sendable (
            _ connection: TCPConnection,
            _ destinationAddress: (UInt8, UInt8, UInt8, UInt8),
            _ destinationPort: UInt16
        ) async -> Void
    ) {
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

    /// Processes one raw inbound IP packet. Anything it provokes in reply
    /// leaves on `outboundPackets`, not through a return value.
    ///
    /// Never throws: every parsing error (a malformed/truncated IPv4
    /// header, TCP header, or UDP header) is caught and treated as "drop
    /// this packet" — silently doing nothing, firing no handler, putting
    /// nothing on `outboundPackets` — since a single malformed packet from a
    /// buggy or hostile peer must never take down the whole tunnel.
    public func receive(_ packet: [UInt8]) async {
        guard let ipHeader = try? packet.withSpan({ span in try IPv4Header.parse(span) }) else {
            return
        }

        let ipHeaderLength = Int(ipHeader.ihl) * 4
        guard packet.count >= ipHeaderLength else { return }
        let ipPayload = Array(packet[ipHeaderLength...])

        switch ipHeader.protocolNumber {
        case 6:  // TCP
            await handleInboundTCP(ipHeader: ipHeader, ipPayload: ipPayload)
        case 17:  // UDP
            await handleInboundUDP(ipHeader: ipHeader, ipPayload: ipPayload)
        default:
            // Unsupported/unrecognized upper-layer protocol: nothing to
            // dispatch to, and no test in this task's scope exercises
            // anything beyond TCP/UDP.
            break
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

    /// Parses `ipPayload` as a TCP segment and dispatches it to the right
    /// `TCPConnection` — looking one up by 4-tuple, or creating a new one
    /// (and the bridge task that carries its output onto `outboundPackets`)
    /// if this is a SYN to a previously-unseen 4-tuple. Drops (does nothing)
    /// on a malformed TCP header, or on a non-SYN segment addressed to a
    /// 4-tuple with no existing connection — there is nothing to dispatch a
    /// stray data/ACK/FIN/RST segment to in that case.
    private func handleInboundTCP(ipHeader: IPv4Header, ipPayload: [UInt8]) async {
        guard let tcpHeader = try? ipPayload.withSpan({ span in try TCPHeader.parse(span) }) else {
            return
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
            return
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

            // Started here, before anything can drive the connection, and
            // before the handler below gets a chance to reach it directly:
            // from this point on every segment it ever produces is carried
            // onto `outboundPackets` without anyone having to ask. (Ordering
            // between this task actually starting and the connection's first
            // yield doesn't matter — the connection's stream is
            // unbounded-buffered, so a segment produced before the loop's
            // first `next()` is simply waiting there for it.)
            //
            // Only the continuation is captured, never `self`: this task never
            // returns (the connection's stream is deliberately never finished),
            // so a strong `self` capture would keep the whole stack alive for
            // as long as the task, which is forever.
            //
            // Deliberately unstructured, and one of the few places that is the
            // right call: this bridge has to outlive `handleInboundTCP`, and
            // outlive it by the entire remaining life of the connection. A task
            // group or `async let` would tie it to this method's scope and tear
            // it down the moment the SYN finished being handled, which is
            // exactly the opposite of what it is for. `outboundBridgeTasks`
            // keeps the handle so eviction (I10) can cancel it later.
            let continuation = outboundContinuation
            outboundBridgeTasks[key] = Task {
                for await segment in newConnection.outboundPackets {
                    continuation.yield(Self.packet(for: segment, on: key))
                }
            }

            if let newTCPConnectionHandler {
                await newTCPConnectionHandler(
                    newConnection,
                    key.destinationAddress,
                    key.destinationPort
                )
            }
        } else {
            // No existing connection, and this isn't a SYN that could start
            // one: nothing to dispatch this segment to.
            return
        }

        // Processing an inbound segment produces control segments
        // (ACK/SYN-ACK/RST) and, often, real data segments too — a
        // retransmission, a fast retransmit, previously-buffered `write()`
        // data that a newly-reopened window finally admits, or the FIN of a
        // close that was waiting on that window. All of them go onto the
        // connection's own `outboundPackets` in the order the state machine
        // produced them, and the bridge task above carries them onward in
        // that same order — so nothing here has to collect, order, or return
        // them.
        await connection.receive(tcpHeader, payload: tcpPayload)
    }

    /// Writes `data` to `connection` (previously handed to a handler
    /// installed via `onNewTCPConnection(_:)`). The IP+TCP packets carrying
    /// it appear on `outboundPackets`.
    ///
    /// Does nothing for a connection this stack doesn't own — there is no
    /// 4-tuple to address the packets with, and this stack deliberately has
    /// no way to invent one (it only ever terminates connections that
    /// arrived addressed to it).
    public func sendTCP(_ data: [UInt8], on connection: TCPConnection) async {
        guard owns(connection) else { return }
        await connection.write(data)
    }

    /// Closes `connection` (RFC 793 §3.5's CLOSE). The FIN may not follow
    /// immediately: if the send window can't yet admit everything `write()`
    /// accepted, `TCPConnection` holds the close pending and releases the FIN
    /// once a later inbound ACK drains the buffer — at which point it reaches
    /// `outboundPackets` like any other side-effect segment, correctly
    /// ordered after the data it sequence-follows.
    public func closeTCP(on connection: TCPConnection) async {
        guard owns(connection) else { return }
        await connection.close()
    }

    /// Advances `connection`'s notion of elapsed time — the hook a caller's
    /// real timer drives. Whatever that produces (a retransmission of the
    /// oldest unacknowledged segment, RFC 6298 §5.4, or nothing at all if
    /// nothing is overdue) reaches `outboundPackets`.
    public func advanceTime(by duration: Duration, on connection: TCPConnection) async {
        guard owns(connection) else { return }
        await connection.advanceTime(by: duration)
    }

    /// Whether `connection` is one this stack created and still owns — the
    /// precondition every `TCPConnection`-taking entry point checks, since a
    /// connection from anywhere else has no 4-tuple here and so nothing to
    /// address its packets with. Identity comparison (`===`) is exact:
    /// `TCPConnection` is an actor, and every entry in `connections` was
    /// created by this stack itself.
    private func owns(_ connection: TCPConnection) -> Bool {
        connections.values.contains { $0 === connection }
    }

    /// Wraps one segment into a full outbound IP+TCP packet for the connection
    /// filed under `key`.
    ///
    /// Every header `TCPConnection` produces already has its source/
    /// destination *ports* swapped relative to the inbound direction (replies
    /// are built from `segment.destinationPort`/`segment.sourcePort`, and
    /// data segments from the `localPort`/`remotePort` learned the same way)
    /// — but `TCPConnection` has no IP-address fields at all, so the
    /// *addresses* have to come from here: outbound source is the 4-tuple's
    /// destination address (i.e. this stack's own), and vice versa.
    ///
    /// `static` so the bridge tasks can call it without hopping back onto this
    /// actor — and, more to the point, without capturing `self` (see the
    /// capture note where they're spawned). It reads nothing but its
    /// arguments, so there is nothing to isolate.
    private static func packet(for segment: TCPOutboundSegment, on key: FourTuple) -> [UInt8] {
        let sourceAddress = key.destinationAddress
        let destinationAddress = key.sourceAddress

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
