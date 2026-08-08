import Testing
@testable import WendyNetStack

/// Task 12's "true gate" (per this plan's own self-review): wires two real
/// `TCPConnection` instances directly to each other -- no shortcuts, no
/// mocked segment exchange -- and pushes megabytes of data through them,
/// first over a clean "wire" and then under simulated packet loss,
/// reordering, and duplication. Individual unit tests (Tasks 1-11) proving
/// each piece works in isolation says nothing about whether the composed
/// state machine actually delivers a correct byte stream end to end; this
/// file is what actually proves that.
@Suite struct `loopback integration` {
    @Test func `transfers several megabytes of data correctly over a clean loopback`() async throws {
        let payload = (0..<(2 * 1024 * 1024)).map { UInt8($0 % 256) }  // 2MB, deterministic pattern
        let received = try await runLoopback(faultMode: .none, payload: payload)
        #expect(received == payload)
    }

    @Test func `drops every Nth packet -- retransmission still delivers every byte correctly`() async throws {
        let payload = (0..<(512 * 1024)).map { UInt8($0 % 256) }
        // With the default 536-byte SMSS, 512KB is ~977 segments, so
        // dropping every 137th one (a number deliberately not a divisor of
        // the SMSS-chunking pattern) causes several genuinely-independent
        // losses spread across the transfer -- exercising both fast
        // retransmit (3 duplicate ACKs) and, if a loss happens too close to
        // the end of the window to get 3 dup ACKs behind it, the RTO path
        // (driven by `runLoopback`'s stall-detection fallback below).
        let received = try await runLoopback(faultMode: .dropEveryNth(137), payload: payload)
        #expect(received == payload)
    }

    @Test func `reorders an adjacent pair of packets -- out-of-order buffering still delivers everything in order`() async throws {
        let payload = (0..<(256 * 1024)).map { UInt8($0 % 256) }
        // Segments 50 and 51 (of ~478 total) arrive swapped: the receiver
        // must buffer #51 out-of-order, then fold it in once #50 (the
        // gap-filler) arrives right after.
        let received = try await runLoopback(faultMode: .reorderPair(at: 50), payload: payload)
        #expect(received == payload)
    }

    @Test func `duplicates a packet -- the receiver does not double-deliver those bytes`() async throws {
        let payload = (0..<(256 * 1024)).map { UInt8($0 % 256) }
        let received = try await runLoopback(faultMode: .duplicate(at: 50), payload: payload)
        #expect(received == payload)
    }

    /// The close-sequence counterpart to the four transfer tests above, and
    /// the single test the final whole-branch review called for by name: the
    /// close path had never been driven end to end against a real peer, only
    /// against hand-built segments in unit tests, which is why three separate
    /// send-side defects survived there. `close()` is called while the vast
    /// majority of the payload is still sitting in the client's outbound
    /// buffer, unsendable under the current send window -- the exact shape
    /// that used to silently discard it.
    @Test func `close after a large write delivers every byte, closes both sides, and leaves no timer work behind`() async throws {
        let payload = (0..<(256 * 1024)).map { UInt8($0 % 256) }
        let (client, server) = try await connectedPair(timeWaitDuration: .milliseconds(100))
        let harness = await LoopbackHarness.make(client: client, server: server, faultMode: .none)

        await harness.writeFromClient(payload)
        await harness.closeClient()

        var received: [UInt8] = []
        var iterations = 0
        while true {
            let clientState = await client.state
            let serverState = await server.state
            if clientState == .closed, serverState == .closed { break }

            iterations += 1
            guard iterations < 200_000 else {
                throw LoopbackStalledError(receivedSoFar: received.count, expected: payload.count)
            }

            let chunk = await harness.pumpAndRead()
            if !chunk.isEmpty {
                received.append(contentsOf: chunk)
                continue
            }
            // The peer application's half of a graceful close: once it has
            // seen the client's FIN, it closes too (RFC 793 §3.5's CLOSE-WAIT
            // -> LAST-ACK edge, which no inbound segment can drive on its own).
            if serverState == .closeWait {
                await harness.closeServer()
                continue
            }
            if await harness.hasSegmentsInFlight() == false {
                // Nothing in either queue: only a timer can still make
                // progress -- a retransmission on either side, or the
                // client's 2*MSL TIME-WAIT countdown.
                await harness.advanceClientTime(by: .seconds(2))
                await harness.advanceServerTime(by: .seconds(2))
            }
        }

        // (a) every byte `write()` accepted actually arrived, before either
        //     side declared the connection over.
        #expect(received == payload)
        // (b) both sides completed the close.
        #expect(await client.state == .closed)
        #expect(await server.state == .closed)
        // (c) nothing is left ticking on either side.
        #expect(await harness.advanceClientTime(by: .seconds(60)).isEmpty)
        #expect(await harness.advanceServerTime(by: .seconds(60)).isEmpty)
    }
}

/// Drives a full clean-network loopback transfer of `payload` from a freshly
/// `connectedPair()` client to server, subject to `faultMode` on the
/// client -> server (data-carrying) direction, and returns everything the
/// server actually read.
///
/// The pump loop below detects a genuine stall (nothing currently in flight
/// in either direction, and no new bytes were read) and responds by
/// advancing the client's clock past the RFC 6298 §2.1 1-second RTO floor,
/// so a loss that fast-retransmit's 3-duplicate-ACK trigger didn't happen to
/// catch (e.g. one near the end of the current window) still eventually
/// recovers via the retransmission timer, exactly as a real stack would.
///
/// A hard iteration cap turns a genuine stack/harness bug that stops all
/// forward progress into a clear test failure instead of an indefinite hang.
private func runLoopback(faultMode: LoopbackHarness.FaultMode, payload: [UInt8]) async throws -> [UInt8] {
    let (client, server) = try await connectedPair()
    let harness = await LoopbackHarness.make(client: client, server: server, faultMode: faultMode)

    await harness.writeFromClient(payload)

    var received: [UInt8] = []
    var consecutiveStalls = 0
    var iterations = 0
    while received.count < payload.count {
        iterations += 1
        guard iterations < 200_000 else {
            throw LoopbackStalledError(receivedSoFar: received.count, expected: payload.count)
        }

        let chunk = await harness.pumpAndRead()
        if !chunk.isEmpty {
            received.append(contentsOf: chunk)
            consecutiveStalls = 0
            continue
        }

        consecutiveStalls += 1
        if consecutiveStalls > 3 {
            let stillInFlight = await harness.hasSegmentsInFlight()
            if !stillInFlight {
                // Nothing left in either direction's queue and nothing new
                // was read: the only thing that can still make progress is
                // the client's retransmission timer. 2 seconds is
                // comfortably past RFC 6298 §2.1's 1-second RTO floor (and
                // well past whatever RTO has backed off to since, per RFC
                // 6298 §5.5's exponential backoff).
                await harness.advanceClientTime(by: .seconds(2))
            }
            consecutiveStalls = 0
        }
    }
    return received
}

/// Drives a `TCPConnection` pair through a real active-open/passive-open
/// three-way handshake (RFC 793 §3.4), using the `#if DEBUG`-only
/// `openActively(...)` test seam on the client side -- see that method's
/// doc comment in `TCPConnection.swift` for why this exists at all rather
/// than driving the handshake by feeding a real SYN-ACK into a connection
/// still sitting in `.listen`, which would misinterpret it as a fresh
/// inbound connection attempt.
///
/// Deliberately doesn't pass `localWindowScaleShift`/`offersTimestamps` to
/// either side: those were exhaustively proven correct against the passive
/// (server) side in Task 10, and this task's job is proving correct byte-
/// stream delivery and fault recovery, not re-proving option negotiation on
/// a code path (active-open) Task 10 never touched.
private func connectedPair(
    timeWaitDuration: Duration = .seconds(240)
) async throws -> (client: TCPConnection, server: TCPConnection) {
    let client = TCPConnection(localISS: TCPSequenceNumber(1_000), timeWaitDuration: timeWaitDuration)
    let server = TCPConnection(localISS: TCPSequenceNumber(9_000_000), timeWaitDuration: timeWaitDuration)

    let syn = await client.openActively(localPort: 50_000, remotePort: 80)
    let synAckResponses = await outboundSegments(from: server) {
        await server.receive(syn, payload: [])
    }
    guard let synAck = synAckResponses.first?.header else {
        throw LoopbackHandshakeError(step: "server did not respond to the client's SYN with a SYN-ACK")
    }

    let finalAcks = await outboundSegments(from: client) {
        await client.receive(synAck, payload: [])
    }
    guard let finalAck = finalAcks.first?.header else {
        throw LoopbackHandshakeError(step: "client did not respond to the server's SYN-ACK with a final ACK")
    }
    await outboundSegments(from: server) {
        await server.receive(finalAck, payload: [])
    }

    guard await client.state == .established, await server.state == .established else {
        throw LoopbackHandshakeError(step: "handshake did not leave both sides established")
    }
    // Both sides must come out of the handshake having recorded the *peer's*
    // advertised window, not their own generous `UInt16.max` default -- the
    // two are only distinguishable here because every handshake segment now
    // actually carries a window field. A zero here would mean the SYN-ACK (or
    // the final ACK) shipped `window = 0` and the receiving side dutifully
    // believed it.
    guard await client.debugEffectiveReceiverWindow == 65535,
        await server.debugEffectiveReceiverWindow == 65535
    else {
        throw LoopbackHandshakeError(step: "handshake did not leave both sides with the peer's advertised window")
    }
    return (client, server)
}

private struct LoopbackHandshakeError: Error, CustomStringConvertible {
    let step: String
    var description: String { "loopback handshake setup failed: \(step)" }
}

private struct LoopbackStalledError: Error, CustomStringConvertible {
    let receivedSoFar: Int
    let expected: Int
    var description: String {
        "loopback pump stalled after delivering \(receivedSoFar)/\(expected) bytes with nothing left in flight or pending retransmission"
    }
}

/// Owns the two undelivered-segment queues between a `connectedPair()`'s
/// `client` and `server`, and applies `faultMode` to the client -> server
/// (data-carrying) direction only -- the direction actually carrying the
/// payload under test in every test in this file. ACK traffic flowing the
/// other way is never faulted; that's not what any of these tests are
/// about, and faulting it too would just add undertested surface area to
/// this harness itself.
///
/// Modeled as an actor (rather than a plain struct threaded through the test
/// function) so that its state -- the pending-segment queues, the
/// fault-injection counters -- has a single, safely-synchronized owner, the
/// same reasoning `TCPConnection` itself documents for why it's an actor.
private actor LoopbackHarness {
    /// How the client -> server direction's wire misbehaves. `at`/`n` values
    /// are all 1-indexed against the count of client -> server *data*
    /// segments actually sent (across `seedInitialClientSegments`,
    /// `pumpAndRead`'s own drain step, and `advanceClientTime`'s
    /// retransmissions combined) -- i.e. every real "send attempt" the
    /// client makes, counted in the order it makes them.
    enum FaultMode: Sendable {
        case none
        /// Drops every `n`th data segment sent.
        case dropEveryNth(Int)
        /// Swaps the delivery order of the segments sent at 1-indexed
        /// positions `at` and `at + 1`.
        case reorderPair(at: Int)
        /// Delivers the segment sent at 1-indexed position `at` twice.
        case duplicate(at: Int)
    }

    private let client: TCPConnection
    private let server: TCPConnection
    private let faultMode: FaultMode

    /// Pending segments not yet delivered to their destination, in send
    /// order. `clientToServer` carries real payload; `serverToClient` is
    /// always bare ACKs in this file's tests (the server never calls
    /// `write()`), but is modeled as the same type for symmetry with how a
    /// real bidirectional link would work.
    private var clientToServer: [TCPOutboundSegment] = []
    private var serverToClient: [TCPOutboundSegment] = []

    /// Running count of every client -> server data-segment send attempt
    /// (fresh sends and retransmissions alike), the basis for `faultMode`'s
    /// 1-indexed positions.
    private var sendAttemptCount = 0
    /// The segment held back by `.reorderPair`, awaiting the one right
    /// after it so the two can be emitted swapped.
    private var heldForReorder: TCPOutboundSegment?

    /// How many segments this harness has already taken off each side's
    /// `outboundPackets` stream. Seeded by `make(client:server:faultMode:)`
    /// from whatever `connectedPair()`'s handshake already consumed, so the
    /// first drain here doesn't try to re-read segments that are gone.
    private var clientDrained = 0
    private var serverDrained = 0

    private init(client: TCPConnection, server: TCPConnection, faultMode: FaultMode) {
        self.client = client
        self.server = server
        self.faultMode = faultMode
    }

    /// The only way to build a harness: an actor's `init` can't `await`, and
    /// the drain watermarks above have to be read off both connections
    /// before the first pump round.
    static func make(client: TCPConnection, server: TCPConnection, faultMode: FaultMode) async -> LoopbackHarness {
        let harness = LoopbackHarness(client: client, server: server, faultMode: faultMode)
        await harness.primeDrainWatermarks()
        return harness
    }

    private func primeDrainWatermarks() async {
        clientDrained = await client.outboundSegmentsEmitted
        serverDrained = await server.outboundSegmentsEmitted
        serverInboundDrained = await server.inboundChunksEmitted
    }

    /// `serverDrained`'s receive-side counterpart: how many chunks of
    /// `server.inbound` have already been taken. Same watermark discipline,
    /// against `inboundChunksEmitted` instead of `outboundSegmentsEmitted`.
    private var serverInboundDrained = 0

    /// Everything the server application has newly received since the last
    /// call, flattened back into a single byte run.
    ///
    /// Never asks `inbound` for more chunks than the connection's own counter
    /// says it produced, so this can't suspend waiting on bytes that don't
    /// exist — the same reason `drainServer()` is written the way it is. It
    /// also can't be wedged by end-of-stream: once the server consumes the
    /// client's FIN, `inbound` finishes and the counter stops moving, so the
    /// guard below short-circuits and no `next()` is ever attempted on the
    /// finished stream.
    private func drainServerInbound() async -> [UInt8] {
        let emitted = await server.inboundChunksEmitted
        let alreadyDrained = serverInboundDrained
        guard emitted > alreadyDrained else { return [] }
        serverInboundDrained = emitted
        var iterator = server.inbound.makeAsyncIterator()
        var bytes: [UInt8] = []
        for _ in 0..<(emitted - alreadyDrained) {
            guard let next = await iterator.next() else { break }
            bytes.append(contentsOf: next)
        }
        return bytes
    }

    /// Everything `client` has put on its outbound stream since the last
    /// call, in production order.
    ///
    /// The count comes from the connection's own monotonic
    /// `outboundSegmentsEmitted`, because an `AsyncStream` cannot say
    /// "nothing more is buffered" — `next()` would simply suspend. Every
    /// element counted here is already buffered by the time this runs
    /// (`TCPConnection` is an actor and yields synchronously), so no `next()`
    /// below actually suspends.
    /// The watermark is advanced before the first `next()`, not after the
    /// loop: every `await` in here gives up this actor's isolation, so
    /// reserving the range up front is what stops two interleaved drains from
    /// both waiting on elements the other took. (`IPStack` used to hold an
    /// identical watermark drain; it no longer does — a bridge task per
    /// connection consumes each stream continuously there instead. This
    /// harness still needs one, because it has to hand each side's segments to
    /// the *other* side under fault injection, which is a pull, not a pipe.)
    private func drainClient() async -> [TCPOutboundSegment] {
        let emitted = await client.outboundSegmentsEmitted
        let alreadyDrained = clientDrained
        guard emitted > alreadyDrained else { return [] }
        clientDrained = emitted
        var iterator = client.outboundPackets.makeAsyncIterator()
        var segments: [TCPOutboundSegment] = []
        for _ in 0..<(emitted - alreadyDrained) {
            guard let next = await iterator.next() else { break }
            segments.append(next)
        }
        return segments
    }

    /// `drainClient()`'s counterpart for the server side.
    private func drainServer() async -> [TCPOutboundSegment] {
        let emitted = await server.outboundSegmentsEmitted
        let alreadyDrained = serverDrained
        guard emitted > alreadyDrained else { return [] }
        serverDrained = emitted
        var iterator = server.outboundPackets.makeAsyncIterator()
        var segments: [TCPOutboundSegment] = []
        for _ in 0..<(emitted - alreadyDrained) {
            guard let next = await iterator.next() else { break }
            segments.append(next)
        }
        return segments
    }

    /// Enqueues everything the client has newly produced, subject to
    /// `faultMode`.
    ///
    /// Every client -> server segment now goes through `applyFault`, where
    /// the pre-stream harness faulted only the ones it could tell apart by
    /// which API they came back from (`write`/`close`/`advanceTime`/
    /// `drainPendingOutbound`) and exempted the control ACKs that
    /// `receive(_:payload:)` returned. One stream can't make that
    /// distinction — and doesn't need to: in every test in this file the
    /// server sends no data at all, so the client emits nothing *but* data
    /// segments in the faulted direction, and the two rules coincide.
    private func enqueueFromClient(_ segments: [TCPOutboundSegment]) {
        for segment in segments {
            clientToServer.append(contentsOf: applyFault(segment))
        }
    }

    /// The local application on the client side calling `write()`.
    func writeFromClient(_ payload: [UInt8]) async {
        await client.write(payload)
        enqueueFromClient(await drainClient())
    }

    /// Advances the client's clock (the test-driving hook for its
    /// retransmission timer), enqueuing whatever it retransmits as a result
    /// -- itself subject to `faultMode`, exactly like any other send
    /// attempt. Returns those segments as sent (pre-fault) so a test can
    /// assert that a clock advance produced nothing at all.
    @discardableResult
    func advanceClientTime(by duration: Duration) async -> [TCPOutboundSegment] {
        await client.advanceTime(by: duration)
        let retransmissions = await drainClient()
        enqueueFromClient(retransmissions)
        return retransmissions
    }

    /// Advances the server's clock, enqueuing whatever it retransmits. The
    /// server -> client direction is never faulted (see this type's doc
    /// comment), so unlike `advanceClientTime` this bypasses `applyFault`.
    @discardableResult
    func advanceServerTime(by duration: Duration) async -> [TCPOutboundSegment] {
        await server.advanceTime(by: duration)
        let retransmissions = await drainServer()
        serverToClient.append(contentsOf: retransmissions)
        return retransmissions
    }

    /// The local application on the client side calling `close()`. Its FIN
    /// may come out immediately (buffer already drained) or later, once an
    /// inbound ACK opens enough window -- `pumpAndRead` picks up the latter
    /// automatically.
    func closeClient() async {
        await client.close()
        enqueueFromClient(await drainClient())
    }

    /// The server application's own `close()`, completing the graceful
    /// close from CLOSE-WAIT.
    func closeServer() async {
        await server.close()
        serverToClient.append(contentsOf: await drainServer())
    }

    /// Whether either direction's queue currently holds an undelivered
    /// segment. Used by `runLoopback`'s stall detector to decide whether
    /// "nothing new was read" means "the network hasn't finished carrying
    /// what's already in flight" (keep pumping) or "genuinely nothing left
    /// to do but wait for a timer" (advance the clock).
    func hasSegmentsInFlight() -> Bool {
        !clientToServer.isEmpty || !serverToClient.isEmpty
    }

    /// One pump round: drains whatever the client has newly generated since
    /// the last call (buffered data a freshly reopened window now admits, or
    /// a fast-retransmit triggered by duplicate ACKs -- both now arriving on
    /// `outboundPackets` like everything else, subject to fault injection),
    /// delivers everything currently queued in both directions to its
    /// destination, and returns whatever new bytes the server application
    /// received on `inbound` as a result.
    ///
    /// Non-optional, unlike the `read() -> [UInt8]?` this used to call: an
    /// empty array now says exactly what that `nil` did ("no new bytes this
    /// round"), and end-of-stream is no longer conflated with it -- the
    /// callers below detect the close through `server.state` instead.
    ///
    /// Delivering a segment to its destination can itself generate more
    /// traffic in the *other* direction (an ACK, or -- for the client,
    /// following an ACK that frees window space -- more data); each such
    /// response is folded into the appropriate queue so a single call
    /// fully settles everything reachable in one round, without the caller
    /// needing to know how many hops that took.
    func pumpAndRead() async -> [UInt8] {
        enqueueFromClient(await drainClient())

        while !clientToServer.isEmpty {
            let segment = clientToServer.removeFirst()
            await server.receive(segment.header, payload: segment.payload)
            // Covers both the ACKs this segment draws and (for symmetry, and
            // so this harness stays correct if a future test ever has the
            // server `write()`) any data the server produces as a side
            // effect. The server -> client direction is never faulted.
            serverToClient.append(contentsOf: await drainServer())
        }

        while !serverToClient.isEmpty {
            let segment = serverToClient.removeFirst()
            await client.receive(segment.header, payload: segment.payload)
            enqueueFromClient(await drainClient())
        }

        return await drainServerInbound()
    }

    /// Applies `faultMode` to one client -> server send attempt, returning
    /// what should actually be enqueued for delivery: the segment
    /// unmodified (no fault due this time), nothing (dropped), the segment
    /// twice (duplicated), or -- for a reorder pair -- nothing now and the
    /// held-back previous segment appended after this one.
    private func applyFault(_ segment: TCPOutboundSegment) -> [TCPOutboundSegment] {
        sendAttemptCount += 1
        let index = sendAttemptCount

        switch faultMode {
        case .none:
            return [segment]
        case .dropEveryNth(let n):
            return index % n == 0 ? [] : [segment]
        case .reorderPair(let at):
            if index == at {
                heldForReorder = segment
                return []
            }
            if index == at + 1, let held = heldForReorder {
                heldForReorder = nil
                return [segment, held]
            }
            return [segment]
        case .duplicate(let at):
            return index == at ? [segment, segment] : [segment]
        }
    }
}
