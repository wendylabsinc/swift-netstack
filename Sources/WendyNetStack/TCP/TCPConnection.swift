/// A single TCP connection's state machine (RFC 793 §3.2 / §3.5).
///
/// This type is the state-machine core of the stack: `receive(_:payload:)`
/// drives the connection's state forward from an inbound segment and yields
/// whatever should go out onto the wire to `outboundPackets` — it performs no
/// I/O itself. Wiring that stream to actual packet transmission (and
/// dispatching inbound segments from a socket/interface to the right
/// connection) is `IPStack`'s job, not this type's.
///
/// Every outbound effect this connection has — the SYN-ACK answering an
/// inbound SYN, the ACKs answering data, the RSTs rejecting a bad handshake,
/// `write(_:)`'s data segments, retransmissions, and this side's FIN — leaves
/// through the single `outboundPackets` stream, in the exact order the state
/// machine produced it. None of them is a return value: an outbound segment
/// is a *side effect* of driving the state machine, not the result of asking
/// it a question, and modeling it that way (closer to `NIOAsyncChannel`'s
/// outbound half) means a caller can never accidentally drop one by ignoring
/// a return value or forgetting a second "drain" call — which is exactly the
/// bug the final whole-branch review found in `IPStack` (I9), where
/// `drainPendingOutbound()` was never wired in and every byte of application
/// data was stranded inside the connection forever.
///
/// The receive direction is modeled the same way, by `inbound`: every in-order
/// byte the peer sends arrives there as a chunk, and — unlike `outboundPackets`
/// — that stream *ends*, at the peer's FIN or at an inbound RST. That gives a
/// consumer both halves of what a byte stream needs and the non-blocking
/// `read() -> [UInt8]?` it replaced could not express: something to await, and
/// a real EOF distinguishable from "nothing right now".
///
/// Task 7 implemented the passive-open 3-way handshake: `.listen` →
/// `.synReceived` → `.established`. Task 8 added in-`.established` data
/// transfer, Task 9 added retransmission/congestion/SACK, and Task 10 (this
/// one) completed the remaining `State` cases with RFC 793 §3.5's full close
/// sequence — active close, passive close, simultaneous close, and abrupt
/// RST handling — plus RFC 7323 window scaling and timestamps.
///
/// Modeled as an actor (rather than a plain struct) because later tasks wire
/// this type to real packet I/O and retransmission timers, both of which
/// need a connection's state mutated safely from concurrent contexts (e.g. a
/// timer firing while a packet is being processed).
public actor TCPConnection {
    /// RFC 793 §3.2's connection states.
    public enum State: Equatable, Sendable {
        case listen
        /// RFC 793 §3.4: this side has sent its own SYN (via the
        /// `#if DEBUG`-only `openActively(...)` test seam below) and is
        /// waiting for the peer's SYN-ACK. Reachable only through active
        /// open — every other state in this file is reached via the
        /// passive-open path this stack's public API models (see the
        /// file-level doc comment) — so it exists purely to let
        /// `WendyNetStackTests`' loopback integration test (Task 12) drive a
        /// second, real `TCPConnection` as the "client" half of a fully
        /// wired handshake.
        case synSent
        case synReceived
        case established
        case finWait1
        case finWait2
        case closeWait
        case closing
        case lastAck
        case timeWait
        case closed
    }

    /// The connection's current state.
    public private(set) var state: State

    /// This side's initial send sequence number (ISS), chosen by the caller
    /// before the handshake begins (RFC 793 §3.3's "initial sequence number
    /// selection" — this type doesn't generate it, it's handed one).
    private let localISS: TCPSequenceNumber

    /// The remote peer's initial sequence number (ISN), learned from the
    /// inbound SYN's `sequenceNumber`. `nil` until a SYN has been received.
    private var remoteISN: TCPSequenceNumber?

    /// RCV.NXT (RFC 793 §3.2): the next sequence number this side expects to
    /// receive — i.e. the cumulative-ACK position. `nil` until the handshake
    /// completes; set once, to `remoteISN + 1` (the SYN itself consumes one
    /// sequence number), when the connection moves to `.established`.
    private var receiveNext: TCPSequenceNumber?

    /// Out-of-order data held pending the gap ahead of `receiveNext` being
    /// filled, keyed by each buffered segment's own starting sequence
    /// number. Kept sorted ascending by sequence number so
    /// `mergeContiguousOutOfOrderSegments()` always considers the
    /// lowest-sequence (i.e. potentially now-contiguous) segment first.
    ///
    /// A plain array of tuples rather than a `Dictionary` because
    /// `TCPSequenceNumber` is `Comparable` but not `Hashable` (RFC 793 §3.3
    /// ordering is signed-difference based, not a hash-friendly notion of
    /// identity), and the buffer is expected to hold only a handful of
    /// segments at a time.
    private var outOfOrderSegments: [(sequence: TCPSequenceNumber, bytes: [UInt8])] = []

    /// In-order bytes reassembled from the wire during the *current*
    /// `receive(_:payload:)` call, staged here until `flushInbound()` hands
    /// them to `inbound` as one contiguous chunk.
    ///
    /// Purely a within-one-call accumulator, never a queue the application
    /// drains: it is always empty by the time `receive(_:payload:)` returns.
    /// Staging exists so that a segment which fills a gap — releasing both its
    /// own payload and everything `mergeContiguousOutOfOrderSegments()` can
    /// now merge behind it — arrives at the consumer as a single contiguous
    /// run rather than as an arbitrary sequence of chunk boundaries that
    /// reflect nothing but the order the peer's retransmissions happened to
    /// land in.
    private var pendingInboundBytes: [UInt8] = []

    /// This connection's local and remote ports, learned from the inbound
    /// SYN (RFC 793 §3.4) and needed to build outbound *data* segments
    /// (`write()`'s segments, and any retransmission of them), which — unlike
    /// the ACK/SYN-ACK/RST responses in `receiveWhileListening`/
    /// `receiveWhileSynReceived`/`receiveWhileEstablished` — aren't built in
    /// direct response to an inbound segment whose ports could just be
    /// swapped. `0` until a SYN has been received (this stack only models
    /// passive opens, so there's always exactly one SYN to learn them from).
    private var localPort: UInt16 = 0
    private var remotePort: UInt16 = 0

    /// SND.UNA (RFC 793 §3.2): the oldest sequence number sent but not yet
    /// acknowledged. `nil` until the handshake completes, at which point it
    /// (like SND.NXT below) starts at `localISS + 1` — the SYN itself
    /// occupies `localISS`.
    private var sendUnacknowledged: TCPSequenceNumber?

    /// SND.NXT (RFC 793 §3.2): the next sequence number this side will use
    /// for new data. `nil` alongside `sendUnacknowledged`.
    private var sendNext: TCPSequenceNumber?

    /// The peer's most recently advertised receive window (RFC 793 §3.7),
    /// in bytes. Starts at the largest unscaled 16-bit window
    /// (`UInt16.max`) as a deliberately generous assumption before any
    /// window has actually been observed from the peer — so that a
    /// connection which hasn't yet exchanged any post-handshake ACK isn't
    /// artificially blocked from sending. Updated from `segment.window` on
    /// every inbound `.ack`-flagged segment once `.established` (see
    /// `receiveWhileEstablished`). Always the raw, unscaled wire value —
    /// RFC 7323 §2.2 window scaling is applied only when *interpreting* this
    /// value, via the `effectiveReceiverWindow` computed property, never by
    /// mutating this stored field itself.
    private var receiverWindow: Int = Int(UInt16.max)

    /// SND.WL1 (RFC 793 §3.2): the sequence number of the segment that most
    /// recently updated `receiverWindow`. Tracked (together with
    /// `sendWindowUpdateAck` below) so that `receiveWhileEstablished` can
    /// apply RFC 793 §3.9's window-update freshness rule before overwriting
    /// `receiverWindow` — `SND.WL1 < SEG.SEQ`, or the `SND.WL2 <= SEG.ACK`
    /// tie-break when `SEG.SEQ == SND.WL1` — which prevents a
    /// reordered/delayed segment carrying a stale, smaller window from
    /// clobbering a more recent update and incorrectly throttling
    /// `write()`/`flushOutboundBuffer()`.
    ///
    /// Initialized to the peer's ISN (one less than the first
    /// established-state segment's sequence number) when the handshake
    /// completes, so the very first post-handshake window update is always
    /// accepted as fresh. `TCPSequenceNumber(0)` until then, though nothing
    /// reads it before `.established` (this field is only consulted from
    /// `receiveWhileEstablished`).
    private var sendWindowUpdateSequence = TCPSequenceNumber(0)

    /// SND.WL2 (RFC 793 §3.2): the acknowledgment number of the segment that
    /// most recently updated `receiverWindow` — see `sendWindowUpdateSequence`.
    private var sendWindowUpdateAck = TCPSequenceNumber(0)

    /// This side's own window-scale shift count (RFC 7323 §2.2), offered in
    /// every outbound SYN-ACK when non-`nil`. `nil` means this side doesn't
    /// offer window scaling at all (the default, preserving pre-Task-10
    /// behavior for every existing test that doesn't pass this parameter).
    ///
    /// This is *not* the shift applied to interpret the peer's advertised
    /// window (that's `negotiatedWindowScale`, learned from the peer's own
    /// SYN) — it's the shift this side tells the peer to apply when
    /// interpreting *this* side's own advertised window. This connection
    /// never actually advertises a nonzero receive window on the wire (see
    /// `dataSegment`/`ackResponse`, which don't set `.window` at all — a
    /// pre-existing gap, not introduced by this task), so the value is only
    /// ever consulted for what to put in the SYN-ACK's option itself.
    private let localWindowScaleShift: UInt8?

    /// The peer's window-scale shift count (RFC 7323 §2.2), learned from the
    /// peer's SYN and retained *only if both sides offered the option* —
    /// per RFC 7323 §1.3, window scaling takes effect exclusively when both
    /// the SYN and the SYN-ACK carried it, not just one side. `nil` whenever
    /// negotiation didn't succeed, in which case `effectiveReceiverWindow`
    /// falls back to the raw, unscaled wire value. Decided once, when the
    /// peer's SYN is first received (`receiveWhileListening`) — a
    /// retransmitted SYN while already `.synReceived` never recomputes it,
    /// matching this file's existing "same ISS, not re-randomized" precedent
    /// for not letting a later duplicate segment disturb already-settled
    /// connection state.
    private var negotiatedWindowScale: UInt8?

    /// Whether this side offers the RFC 7323 §3 Timestamps option in its
    /// SYN-ACK. Like `localWindowScaleShift`, `false` by default so every
    /// pre-Task-10 test is unaffected.
    private let offersTimestamps: Bool

    /// Whether the Timestamps option was actually negotiated: `offersTimestamps`
    /// AND the peer's SYN itself carried a timestamp (RFC 7323 §3.2 — a TCP
    /// must not start sending TSopt on later segments, including its own
    /// SYN-ACK, unless the peer's SYN offered it first). Decided once at SYN
    /// receipt, same as `negotiatedWindowScale`.
    private var timestampsNegotiated = false

    /// The most recently received peer timestamp value (RFC 7323 §3's TSval),
    /// echoed back verbatim as TSecr on this side's next outbound segment.
    /// Updated unconditionally from *every* inbound segment carrying a
    /// timestamp option, in `receive(_:payload:)`, regardless of state or
    /// any other guard — unlike `sendWindowUpdateSequence`/`sendWindowUpdateAck`,
    /// there is no freshness/ordering gate here to poison: unconditional
    /// last-write-wins means a stray malformed segment's bogus value is
    /// simply overwritten by the very next legitimate segment, with no
    /// comparison-based state a bad value could ever get permanently stuck
    /// behind.
    private var mostRecentPeerTimestampValue: UInt32 = 0

    /// A simple strictly-increasing counter used as this side's own
    /// outbound TSval once timestamps are negotiated — see
    /// `timestampOptionIfNegotiated()`. Deliberately not tied to real
    /// elapsed time (unlike `TCPRetransmissionTimer`'s RTO, which genuinely
    /// needs wall-clock-denominated math): RFC 7323 only requires TSval to be
    /// monotonically non-decreasing, and a plain counter satisfies that
    /// trivially and testably without adding `Duration`-to-integer
    /// conversion arithmetic that has nothing to do with what this task
    /// actually needs to prove.
    private var nextTimestampValue: UInt32 = 0

    /// This side's own FIN's sequence number, set once when this side sends
    /// its FIN (`finSegment()`, from `close()`) and consulted by
    /// `acknowledgeLocalFinIfCovered` to recognize when an inbound ACK
    /// actually covers it. `nil` until `close()` is called.
    private var localFinSequence: TCPSequenceNumber?

    /// How long `.timeWait` waits (once entered) before `advanceTime(by:)`
    /// moves the connection to `.closed` — RFC 793 §3.5's 2·MSL, made
    /// configurable so tests don't have to simulate the real several-minute
    /// delay. Defaults to 240s (2 × the classic 120s MSL).
    private let timeWaitDuration: Duration

    /// Time remaining in `.timeWait`, ticked down by `advanceTime(by:)`.
    /// `nil` outside `.timeWait` (or before it's ever been entered).
    private var timeWaitRemaining: Duration?

    /// The negotiated (or, since this stack doesn't yet negotiate MSS,
    /// default-assumed) sender maximum segment size, in bytes — the largest
    /// chunk `write()` will ever put in one outbound segment, and the value
    /// fed to `TCPCongestionController`'s SMSS-denominated formulas.
    private let senderMaximumSegmentSize: Int

    /// RFC 5681 Reno congestion control (Task 6), tracking `cwnd`/`ssthresh`
    /// for this connection's send side.
    private var congestionController: TCPCongestionController

    /// RFC 6298 retransmission-timeout estimation (Task 5) for this
    /// connection's send side.
    private var retransmissionTimer = TCPRetransmissionTimer()

    /// Segments sent but not yet fully acknowledged, oldest first (FIFO by
    /// construction: `flushOutboundBuffer()` only ever appends to the end,
    /// and acknowledgment/retransmission only ever removes/mutates from the
    /// front). This is this side's authoritative record of `FlightSize`
    /// (RFC 5681) — real bytes-in-flight, not an approximation from `cwnd`
    /// — and of what bytes a retransmission actually needs to resend, since
    /// `TCPHeader` carries no payload of its own.
    private var retransmissionQueue: [OutstandingSegment] = []

    /// Data handed to `write()` that didn't fit under the current send
    /// window (`min(receiverWindow, cwnd)` minus bytes already in flight)
    /// at the time it was written. Flushed opportunistically —
    /// `flushOutboundBuffer()` is called both from `write()` itself and
    /// from `processInboundAcknowledgment(_:payload:)` after an ACK frees up
    /// window space — rather than requiring the caller to call `write()`
    /// again with no new data just to notice the window reopened.
    private var outboundBuffer: [UInt8] = []

    /// Every segment this connection wants to put on the wire, in the order
    /// the state machine produced it — control segments (SYN-ACK/ACK/RST) and
    /// data segments (`write(_:)`'s output, retransmissions, this side's FIN)
    /// alike, each paired with its payload (empty for the control ones).
    ///
    /// Unbounded-buffered (`makeStream()`'s default), and deliberately never
    /// finished: a connection that reaches `.closed` can still be returned to
    /// `.listen` by `returnToListen()` and serve a completely new peer, so
    /// there is no point at which "no more segments will ever be produced" is
    /// actually true for the life of the object.
    ///
    /// Because yielding is synchronous and this type is an actor, every
    /// segment an actor method produces has already been yielded by the time
    /// the `await` on that method returns to the caller — so a consumer that
    /// knows how many segments an action should produce can read exactly that
    /// many back without ever racing the producer.
    /// `nonisolated` because it is an immutable, `Sendable` handle: reading
    /// the property hands out the stream itself, which needs no actor hop,
    /// while every element that travels through it is still produced under
    /// this actor's isolation.
    ///
    /// **Single-consumer, like every `AsyncStream`.** For a connection
    /// `IPStack` created, `IPStack` itself is already draining this stream
    /// continuously (a per-connection bridge task, forwarding each segment
    /// into `IPStack.outboundPackets` as a serialized packet) — a second,
    /// independent consumer (e.g. code reached from `onNewTCPConnection`'s
    /// handler reading this property directly) does not get its own copy of
    /// what's already gone by, and does not merely miss a few segments: a
    /// second concurrent iterator over the same `AsyncStream` traps outright.
    /// A handler that needs this connection's outbound bytes should read them
    /// from `IPStack.outboundPackets` (already serialized, already addressed)
    /// instead of touching this property on a connection it didn't create
    /// itself.
    public nonisolated let outboundPackets: AsyncStream<TCPOutboundSegment>

    /// The write end of `outboundPackets`. Private: nothing outside this type
    /// may inject a segment into a connection's outbound stream.
    private let outboundContinuation: AsyncStream<TCPOutboundSegment>.Continuation

    /// How many segments have been yielded to `outboundPackets` over this
    /// connection's whole lifetime — monotonic, never reset (not even by
    /// `returnToListen()`, which otherwise restores a connection to its
    /// as-constructed state; the stream itself survives that transition, so
    /// its running total has to as well).
    ///
    /// Exists so in-module consumers that must drain in lockstep with the
    /// state machine can take exactly the number of segments a given action
    /// emitted, rather than blocking on an `AsyncStream` that has no way to
    /// report "nothing more is buffered right now" — its `next()` would simply
    /// suspend. `IPStack` no longer pull-drains connections (its bridge tasks
    /// consume them continuously), but it still sums this counter across its
    /// connections to answer the same question one level up, and the loopback
    /// harness and stream test helpers both depend on it directly.
    ///
    /// Deliberately not `public`: an in-module seam, not part of this type's
    /// API. A consumer outside the module has the stream and nothing else.
    private(set) var outboundSegmentsEmitted = 0

    /// Every in-order byte the peer sends, in stream order, as contiguous
    /// chunks — the receive-side mirror of `outboundPackets`, and this type's
    /// entire application-facing read API.
    ///
    /// Unlike `outboundPackets`, this stream **is** finished, at exactly the
    /// two points where the peer can never send another byte on this
    /// connection:
    ///
    /// - the peer's FIN is consumed (ESTABLISHED -> CLOSE-WAIT, and the
    ///   FIN-WAIT-1/FIN-WAIT-2 edges into CLOSING/TIME-WAIT) — a graceful
    ///   half-close, RFC 793 §3.5;
    /// - `resetConnection()` runs (an inbound RST in any synchronized state,
    ///   RFC 793 §3.9) — an abrupt abort.
    ///
    /// That termination is the whole point of modeling this as a stream: a
    /// consumer bridging these bytes onward (the Mesh VPN's `CloudTunnel.relay`
    /// `readFlow`) needs to *await* data and needs a real EOF, neither of which
    /// the non-blocking `read() -> [UInt8]?` this replaced could express — its
    /// `nil` meant "nothing right now", indistinguishable from "nothing ever
    /// again".
    ///
    /// Deliberately *not* finished by `returnToListen()`: that path (a RST
    /// while `.synReceived`, on a passively-opened connection) recycles the
    /// object for a completely new peer, and no data can have been delivered
    /// before the handshake completed, so the stream is still pristine and is
    /// reused as-is — exactly as `outboundPackets` is.
    ///
    /// `nonisolated` for the same reason `outboundPackets` is: reading the
    /// property hands out an immutable, `Sendable` handle, while every chunk
    /// travelling through it is produced under this actor's isolation.
    ///
    /// Three things to know as a consumer:
    /// - **Unbounded, no backpressure.** `AsyncStream`'s default buffering
    ///   policy is `.unbounded` — a consumer that stops calling `next()`
    ///   doesn't slow this connection down; bytes queue in memory instead
    ///   (the same "no bounded receive buffer" tradeoff `receiverWindow`'s
    ///   own doc comment already accepts for this stack's current scope).
    /// - **Single-consumer.** `AsyncStream` supports exactly one active
    ///   iterator; a second concurrent `for await`/`next()` over the same
    ///   `inbound` traps. Bridge to at most one consumer per connection.
    /// - **A connection abandoned before EOF never finishes this.** If a
    ///   caller simply stops driving `receive(_:payload:)` for a connection
    ///   sitting in `.established`/`.finWait2` (no FIN, no RST ever arrives),
    ///   `inbound` stays open forever — this task doesn't add any idle-timeout
    ///   or reaping behavior (already-tracked as deferred scope, see I10 in
    ///   the final whole-branch review).
    public nonisolated let inbound: AsyncStream<[UInt8]>

    /// The write end of `inbound`. Private: nothing outside this type may
    /// inject bytes into a connection's receive stream, or end it.
    private let inboundContinuation: AsyncStream<[UInt8]>.Continuation

    /// How many chunks have been yielded to `inbound` over this connection's
    /// whole lifetime — monotonic, never reset, the exact receive-side
    /// counterpart of `outboundSegmentsEmitted`, and deliberately not `public`
    /// for the same reason: it is an in-module seam for consumers that must
    /// drain synchronously with the state machine, not part of this type's
    /// API. (`AsyncStream` has no way to report "nothing more is buffered
    /// right now"; `next()` would simply suspend.)
    private(set) var inboundChunksEmitted = 0

    /// Whether `close()` has been called but this side's FIN hasn't been
    /// emitted yet, because `outboundBuffer` still held bytes the send
    /// window couldn't admit.
    ///
    /// RFC 793 §3.5's CLOSE is defined as "queue this until all preceding
    /// SENDs have been segmentized, then form a FIN segment and send it" —
    /// the FIN takes the sequence number *after* all queued data, so emitting
    /// it while data is still buffered would tell the peer the stream ended
    /// at a sequence number covering bytes it will never receive. The
    /// connection therefore stays `.established`/`.closeWait` until the
    /// buffer drains (blocking further `write()`s, since the application has
    /// already said it's done sending), and `emitFinIfFullyFlushed()` sends
    /// the FIN the moment it does.
    private var closeRequested = false

    /// A segment this side sent that hasn't been fully acknowledged yet.
    private struct OutstandingSegment {
        /// This segment's first sequence number.
        var sequenceStart: TCPSequenceNumber
        /// The actual payload bytes, needed to rebuild the segment if it has
        /// to be retransmitted.
        var bytes: [UInt8]
        /// Whether this entry is this side's own FIN rather than a data
        /// segment. A FIN occupies one sequence number of its own (RFC 793
        /// §3.3) despite carrying no payload bytes, and has to be rebuilt as
        /// a FIN — not as a zero-length data segment — if it's retransmitted.
        var carriesFin: Bool = false
        /// Time elapsed (accumulated via `advanceTime(by:)`) since this
        /// segment was last (re)sent. Compared against
        /// `retransmissionTimer.currentRTO` to decide when it's overdue, and
        /// — for whichever segment an ACK newly covers — read off as the RTT
        /// sample, unless `wasRetransmitted` disqualifies it (Karn's
        /// algorithm).
        var timeSinceSend: Duration = .zero
        /// Whether this exact segment has been retransmitted since it was
        /// first sent. Per Karn's algorithm (RFC 6298 §2's discussion,
        /// RFC 6298 §5's retransmission-ambiguity problem): once a segment
        /// has been retransmitted, an ACK that later covers it can't be
        /// unambiguously attributed to the original transmission or the
        /// retransmission, so its `timeSinceSend` must never be fed to
        /// `TCPRetransmissionTimer.recordRoundTrip(_:)` as an RTT sample.
        var wasRetransmitted: Bool = false

        /// How many sequence numbers this entry occupies: its payload
        /// length, plus one for a FIN (RFC 793 §3.3).
        var sequenceLength: Int32 {
            Int32(bytes.count) + (carriesFin ? 1 : 0)
        }

        /// One past this entry's last sequence number — the acknowledgment
        /// number a peer has to reach for this entry to be fully covered.
        var sequenceEnd: TCPSequenceNumber {
            sequenceStart + sequenceLength
        }
    }

    /// Creates a connection in `.listen` state (a passive open, RFC 793
    /// §3.5), ready to receive an inbound SYN.
    ///
    /// - Parameters:
    ///   - localISS: This side's initial send sequence number for the
    ///     connection.
    ///   - senderMaximumSegmentSize: The SMSS to assume for this connection's
    ///     send side (both the largest chunk `write()` will put in one
    ///     outbound segment, and the value RFC 5681's congestion-control
    ///     formulas are denominated in). Defaults to 536 bytes — RFC 879's
    ///     default MSS for IPv4 when no MSS option has been negotiated —
    ///     since this stack doesn't yet parse/negotiate the MSS option
    ///     itself (that's the receive side's concern in `TCPOptions`, Task
    ///     4; wiring a negotiated value into this connection is later
    ///     tasks' territory).
    ///   - localWindowScaleShift: The window-scale shift count (RFC 7323
    ///     §2.2) this side offers in its SYN-ACK. `nil` (the default) means
    ///     this side doesn't offer window scaling at all, so it can never be
    ///     negotiated regardless of what the peer offers.
    ///   - offersTimestamps: Whether this side offers the RFC 7323 §3
    ///     Timestamps option in its SYN-ACK. `false` by default.
    ///   - timeWaitDuration: How long `.timeWait` lasts before
    ///     `advanceTime(by:)` moves the connection to `.closed` — RFC 793
    ///     §3.5's 2·MSL. Defaults to 240s; tests should pass something much
    ///     shorter.
    public init(
        localISS: TCPSequenceNumber,
        senderMaximumSegmentSize: Int = 536,
        localWindowScaleShift: UInt8? = nil,
        offersTimestamps: Bool = false,
        timeWaitDuration: Duration = .seconds(240)
    ) {
        self.state = .listen
        self.localISS = localISS
        self.remoteISN = nil
        self.receiveNext = nil
        self.senderMaximumSegmentSize = senderMaximumSegmentSize
        self.congestionController = TCPCongestionController(senderMaximumSegmentSize: senderMaximumSegmentSize)
        self.localWindowScaleShift = localWindowScaleShift
        self.offersTimestamps = offersTimestamps
        self.timeWaitDuration = timeWaitDuration
        let (stream, continuation) = AsyncStream<TCPOutboundSegment>.makeStream()
        self.outboundPackets = stream
        self.outboundContinuation = continuation
        let (inboundStream, inboundContinuation) = AsyncStream<[UInt8]>.makeStream()
        self.inbound = inboundStream
        self.inboundContinuation = inboundContinuation
    }

    /// Puts a payload-free control segment (SYN-ACK/ACK/RST/FIN) on
    /// `outboundPackets`.
    private func emit(_ header: TCPHeader) {
        emit(TCPOutboundSegment(header: header, payload: []))
    }

    /// Puts `segment` on `outboundPackets`.
    ///
    /// Synchronous and non-suspending by construction (`Continuation.yield`
    /// never suspends, and the stream is unbounded), which is what lets every
    /// call site below sit exactly where the pre-stream code's corresponding
    /// `return`/`pendingOutboundSegments.append` sat: there is no suspension
    /// point here for another task to re-enter this actor through, so a
    /// segment can never be observed "mid-transition" between two state
    /// mutations that used to straddle it.
    private func emit(_ segment: TCPOutboundSegment) {
        outboundSegmentsEmitted += 1
        outboundContinuation.yield(segment)
    }

    /// Hands whatever `pendingInboundBytes` accumulated during the current
    /// `receive(_:payload:)` call to `inbound`, as one chunk, and clears it.
    ///
    /// Synchronous and non-suspending for the same reason `emit(_:)` is
    /// (`Continuation.yield` never suspends on an unbounded stream), so no
    /// other task can re-enter this actor between the bytes leaving the
    /// staging buffer and arriving on the stream.
    ///
    /// A no-op when nothing was staged: an empty chunk on `inbound` would be
    /// indistinguishable at the consumer from a real zero-byte delivery, and
    /// the state machine has no such thing to report.
    private func flushInbound() {
        guard !pendingInboundBytes.isEmpty else { return }
        inboundChunksEmitted += 1
        inboundContinuation.yield(pendingInboundBytes)
        pendingInboundBytes = []
    }

    /// Ends `inbound` — the peer will never send another byte on this
    /// connection (its FIN was consumed, or an RST aborted things).
    ///
    /// **Flushes first, always.** A FIN can carry payload of its own (RFC 793
    /// §3.3 puts the FIN at the sequence number immediately *after* whatever
    /// bytes rode with it), so the very same `receive(_:payload:)` call that
    /// reaches a "peer is done" transition may also have just staged the last
    /// chunk of the stream. Finishing before flushing would silently drop
    /// exactly those bytes. Callers already flush on the normal path (see
    /// `processInboundDataAndFin`); doing it here as well makes that ordering
    /// impossible to get wrong from any future call site.
    ///
    /// Idempotent: `Continuation.finish()` after a first `finish()` does
    /// nothing, which is what lets the FIN-consuming handlers call this
    /// without each having to know whether some earlier transition already
    /// did.
    private func finishInbound() {
        flushInbound()
        inboundContinuation.finish()
    }

    /// Processes one inbound segment against the connection's current state,
    /// yielding whatever should go out in response — control segments
    /// (ACK/SYN-ACK/RST) and any data segments the same inbound segment
    /// happened to release (a retransmission, or previously-buffered
    /// `write()` data now fitting under a newly-opened window) — to
    /// `outboundPackets`, in production order.
    ///
    /// Performs no I/O; the caller is responsible for actually transmitting
    /// what comes out of the stream.
    public func receive(_ segment: TCPHeader, payload: [UInt8]) {
        // RFC 793 §3.9's *first* processing step for every synchronized
        // state ("first check sequence number"), and therefore the first
        // thing this method does — ahead of the RST branch, ahead of the
        // timestamp update, ahead of the state switch. Everything below this
        // point may now assume the segment's SEG.SEQ actually falls inside
        // this side's advertised receive window.
        //
        // This is the general rule that Tasks 9 and 10 were compensating for
        // the absence of, one field at a time: Task 9's SND.WL1/SND.WL2
        // range guard (`receiveWhileEstablished`) and Task 10's FIN-coverage
        // range guard (`segmentAcknowledgesLocalFin`) both exist to stop a
        // segment with an arbitrary SEG.SEQ from poisoning state it has no
        // business touching. Both of those guards are deliberately KEPT: they
        // bound SEG.ACK, which this check says nothing about, and a segment
        // can be perfectly acceptable by SEG.SEQ while still carrying a
        // nonsense SEG.ACK.
        if let expected = acceptabilityReceiveNext(),
            !isDuplicateOpeningSyn(segment),
            !isAcceptable(segment, payload: payload, receiveNext: expected)
        {
            // RFC 793 §3.9: "If an incoming segment is not acceptable, an
            // acknowledgment should be sent in reply (unless the RST bit is
            // set, if so drop the segment and return):
            // <SEQ=SND.NXT><ACK=RCV.NXT><CTL=ACK>. After sending the
            // acknowledgment, drop the unacceptable segment and return."
            //
            // The RST carve-out is the whole reason this check has to run
            // before the RST branch below rather than beside it: answering an
            // unacceptable RST with an ACK would make this stack an
            // amplifier for blind-reset probing, which is exactly what the
            // §3.9 text (and, far more explicitly, RFC 5961) is guarding
            // against.
            if segment.flags.contains(.rst) {
                return
            }
            emit(ackResponse(acknowledging: expected, to: segment))
            return
        }

        // RFC 793 §3.5: a RST's effect depends on which state it arrives in.
        // Checked ahead of every other flag (but *after* the acceptability
        // test above), since an abrupt reset pre-empts whatever else the
        // segment might otherwise have caused.
        if segment.flags.contains(.rst) {
            switch state {
            case .listen, .closed:
                // LISTEN: RFC 793 §3.9 says an incoming RST is simply
                // ignored. CLOSED: nothing to reset.
                break
            case .synReceived:
                // RFC 793 §3.9 (SEGMENT ARRIVES, SYN-RECEIVED, RST bit set):
                // "If this connection was initiated with a passive OPEN...
                // then return this connection to LISTEN state and return."
                // This stack only ever models passive opens (every
                // `.synReceived` connection got there via `receiveWhileListening`),
                // so that's unconditionally the right branch here — NOT the
                // "close to CLOSED" behavior every other synchronized state
                // gets below.
                returnToListen()
            case .synSent:
                // RFC 793 §3.9 (SEGMENT ARRIVES, SYN-SENT, RST bit set): "If
                // the ACK was acceptable then signal the user 'error:
                // connection reset', ... and go to the CLOSED state" — i.e.
                // abort directly to CLOSED, same as every other synchronized
                // state below. This is deliberately NOT the `.synReceived`
                // "return to LISTEN" carve-out above: that rule is specific
                // to a passively-opened connection giving up and going back
                // to listening for the next SYN, which has no analog for an
                // active opener (there is no "listen" to return to). This
                // is the one active-open state this file models, so it gets
                // its own explicit case here rather than silently falling
                // into `default` below (which would behave identically, but
                // leaves the RFC citation undocumented at the call site).
                resetConnection()
            default:
                // ESTABLISHED/FIN-WAIT-1/FIN-WAIT-2/CLOSE-WAIT/CLOSING/
                // LAST-ACK/TIME-WAIT: RFC 793 §3.9's general rule for "in the
                // states listed above" — a RST aborts the connection and
                // moves it straight to CLOSED, discarding buffered state.
                resetConnection()
            }
            return
        }

        // RFC 7323 §3: unconditional last-write-wins — see this property's
        // doc comment for why an out-of-range/malformed TSval here can never
        // poison anything the way a missing bound check almost did for
        // SND.WL1/SND.WL2 in Task 9.
        if let timestamp = segment.options.timestamp {
            mostRecentPeerTimestampValue = timestamp.value
        }

        switch state {
        case .listen:
            receiveWhileListening(segment)
        case .synSent:
            receiveWhileSynSent(segment)
        case .synReceived:
            receiveWhileSynReceived(segment)
        case .established:
            receiveWhileEstablished(segment, payload: payload)
        case .finWait1:
            receiveWhileFinWait1(segment, payload: payload)
        case .finWait2:
            receiveWhileFinWait2(segment, payload: payload)
        case .closeWait:
            receiveWhileCloseWait(segment, payload: payload)
        case .closing:
            receiveWhileClosing(segment, payload: payload)
        case .lastAck:
            receiveWhileLastAck(segment, payload: payload)
        case .timeWait:
            receiveWhileTimeWait(segment)
        case .closed:
            break
        }
    }

    /// Initiates the active-close (from `.established`) or passive-close
    /// (from `.closeWait`) half of RFC 793 §3.5's close sequence: flushes
    /// whatever `write()` accepted but the send window hadn't admitted yet,
    /// then sends this side's FIN and moves to the corresponding next state.
    /// Any other state (including `.closed`) emits nothing — there's no
    /// second FIN to send.
    ///
    /// RFC 793 §3.5 defines CLOSE as "queue this until all preceding SENDs
    /// have been segmentized, then form a FIN segment and send it". If the
    /// send window can't admit everything still buffered, this emits only the
    /// data the flush could get out (possibly nothing at all) and records
    /// that a close is pending; the FIN follows on `outboundPackets` the
    /// moment a later inbound ACK opens enough window for the buffer to
    /// drain. Either way, no byte `write()` accepted is ever dropped, and the
    /// FIN never claims a sequence number covering data the peer won't
    /// receive.
    ///
    /// Because both the flushed data and the FIN now leave through the same
    /// stream, the FIN is guaranteed to be observed *after* the data it
    /// sequence-follows. That used not to hold for `IPStack`, which
    /// serialized `close()`'s `[TCPHeader]` return value ahead of
    /// `drainPendingOutbound()`'s data and so put the FIN on the wire first.
    public func close() {
        guard state == .established || state == .closeWait else { return }
        closeRequested = true
        flushOutboundBuffer()
        guard let fin = emitFinIfFullyFlushed() else { return }
        emit(fin)
    }

    /// RFC 793 §3.8's ABORT: tears this connection down abruptly, *from this
    /// side*, telling the peer with an outbound RST.
    ///
    /// The counterpart of the inbound-RST path (`receive(_:payload:)`'s RST
    /// branch), and deliberately built on the very same cleanup
    /// (`resetConnection()`) so the two can never diverge on what "aborted"
    /// leaves behind: `.closed`, no buffered read/write/retransmission state,
    /// and `inbound` finished so a consumer parked in `next()` learns now
    /// rather than hanging for the life of the process. The *only* thing this
    /// adds is emitting the reset — an inbound RST never needs to, since the
    /// peer that sent it already knows.
    ///
    /// `outboundPackets` is deliberately NOT finished, exactly as it isn't on
    /// any other route into `.closed`: a connection can still be recycled by
    /// `returnToListen()`, and `IPStack`'s per-connection bridge task is the
    /// single consumer of that stream for the connection's whole life. See
    /// that property's own doc comment.
    ///
    /// **Which states send a reset** is §3.8's own table, not a simplification:
    /// SYN-RECEIVED, ESTABLISHED, FIN-WAIT-1, FIN-WAIT-2 and CLOSE-WAIT send
    /// `<SEQ=SND.NXT><CTL=RST>`; LISTEN and SYN-SENT have nothing to reset
    /// (and, in LISTEN, not even ports to address a segment with — they're
    /// still `0` until a SYN is received); CLOSING, LAST-ACK and TIME-WAIT
    /// have already exchanged FINs, so the peer knows the connection is over
    /// and §3.8 says only "respond with ok and delete the TCB". CLOSED is a
    /// no-op, which also makes repeated `abort()` calls idempotent.
    ///
    /// SND.NXT is the sequence number that matters: it is precisely the peer's
    /// RCV.NXT (plus whatever this side has in flight), so the reset lands
    /// inside the peer's receive window and passes RFC 793 §3.9's
    /// acceptability test — which a peer runs *before* its own RST branch, and
    /// which silently drops an unacceptable RST. `sendNext ?? (localISS + 1)`
    /// matches `ackResponse`/`finSegment`'s existing precedent for the states
    /// (only `.synReceived`, here) where SND.NXT hasn't been committed yet but
    /// this side's SYN has already consumed `localISS`.
    ///
    /// No ACK bit, no window and no timestamp option, matching the only other
    /// reset this file builds (`receiveWhileSynReceived`'s). A peer processing
    /// a reset moves straight to CLOSED without reading any of them, and
    /// `timestampOptionIfNegotiated()` would additionally advance this side's
    /// TSval clock as a side effect of a teardown.
    public func abort() {
        switch state {
        case .synReceived, .established, .finWait1, .finWait2, .closeWait:
            var reset = TCPHeader(
                sourcePort: localPort,
                destinationPort: remotePort,
                sequenceNumber: sendNext ?? (localISS + 1),
                acknowledgmentNumber: TCPSequenceNumber(0)
            )
            reset.flags = [.rst]
            emit(reset)
        case .listen, .synSent, .closing, .lastAck, .timeWait, .closed:
            break
        }
        // Emitted first, then the cleanup — `resetConnection()` moves `state`
        // to `.closed` and is what the switch above has to run ahead of, and
        // nothing it clears is read while building the reset.
        resetConnection()
    }

    /// Emits this side's FIN and makes the corresponding state transition —
    /// but only once a close has actually been requested AND every byte
    /// `write()` accepted has been handed to `retransmissionQueue`. See
    /// `closeRequested`.
    ///
    /// Called from `close()` itself (the common case, where the buffer was
    /// already empty or drained in one go) and from
    /// `processInboundAcknowledgment` right after its own flush, which is
    /// the only other place `outboundBuffer` can shrink.
    private func emitFinIfFullyFlushed() -> TCPHeader? {
        guard closeRequested, outboundBuffer.isEmpty else { return nil }
        switch state {
        case .established:
            state = .finWait1
        case .closeWait:
            state = .lastAck
        default:
            // A close that was still pending when the connection left
            // ESTABLISHED/CLOSE-WAIT by some route other than sending a FIN
            // — in practice a RST, which moves straight to `.closed` and
            // clears `closeRequested` via `resetConnection()` anyway. Every
            // remaining state has either already sent its FIN or been
            // aborted, so there is nothing to send here.
            return nil
        }
        closeRequested = false
        return finSegment()
    }

    /// Queues `data` for transmission and immediately sends as much of it
    /// (plus anything already buffered from an earlier call) as the current
    /// send window allows: `min(receiverWindow, congestionWindow)` minus
    /// bytes already in flight (RFC 793 §3.7 flow control combined with RFC
    /// 5681 congestion control), chunked to at most
    /// `senderMaximumSegmentSize` bytes per segment. Whatever doesn't fit is
    /// held in `outboundBuffer` and sent later — see `flushOutboundBuffer()`.
    ///
    /// Queues and emits nothing if the connection isn't
    /// `.established`: this stack has no notion of a "queue data before the
    /// connection exists" API, and — even now that Task 10 has implemented
    /// `.closeWait` (a state that, per RFC 793 §3.5, could legitimately
    /// still send half-closed data, since only the *peer's* sending side has
    /// closed) — deliberately still doesn't extend `write()` to it: no test
    /// in this task's scope exercises that half-close-send path, and adding
    /// it untested now would be exactly the "speculative untested code
    /// path" prior reviews of this file have repeatedly flagged. Left for
    /// whichever later task actually needs and can test it.
    ///
    /// Also drops the data once `close()` has been called: the application has
    /// declared it has nothing further to send, and RFC 793 §3.5's CLOSE
    /// fixes this side's FIN at the sequence number after everything already
    /// queued — accepting more data afterwards would either strand it behind
    /// a FIN that has already been sent, or (worse) move the FIN's sequence
    /// number after the peer has already seen it.
    public func write(_ data: [UInt8]) async {
        guard state == .established, !closeRequested else { return }
        outboundBuffer.append(contentsOf: data)
        flushOutboundBuffer()
    }

    /// Test-driving hook for the retransmission timer: advances this
    /// connection's notion of elapsed time by `duration`, and — if the
    /// oldest still-unacknowledged segment's time-since-sent has reached the
    /// current RTO (RFC 6298 §5.1's "the retransmission timer expires") —
    /// retransmits exactly that segment (§5.4: "Retransmit the earliest
    /// segment that has not been acknowledged"), doubles the RTO (§5.5) and
    /// notifies the congestion controller of the timeout (RFC 5681 §3.1).
    ///
    /// Production code (once `IPStack`, a later task, wires this connection
    /// to real packet I/O) would call this from an actual timer/clock; tests
    /// call it directly with an explicit duration, per this plan's global
    /// constraint against depending on real wall-clock time in tests.
    ///
    /// Only the single oldest outstanding segment is ever retransmitted by
    /// this method — matching RFC 6298 §5.4's single-timer-per-connection
    /// model ("Retransmit the earliest segment that has not been
    /// acknowledged") — never every overdue segment in the queue at once.
    /// Known limitation of that model: if a *later*-queued segment is
    /// independently overdue while an *earlier* one is still outstanding,
    /// this method won't retransmit it until it becomes the earliest
    /// outstanding segment itself (i.e. until everything ahead of it has
    /// been acknowledged) — repeated calls keep re-checking only index 0,
    /// which after a retransmission has its own `timeSinceSend` reset to
    /// zero and so is unlikely to be immediately due again. Recovering a
    /// loss further back in the window without waiting on that chain is
    /// exactly what the duplicate-ACK / SACK-aware fast-retransmit path
    /// (`processDuplicateAcknowledgment`) is for.
    public func advanceTime(by duration: Duration) {
        // RFC 793 §3.5's 2·MSL TIME-WAIT timer, ticked down independently of
        // (and before) the retransmission-queue check below — the two are
        // unrelated clocks that happen to share this same test-driving hook.
        if state == .timeWait, let remaining = timeWaitRemaining {
            let newRemaining = remaining - duration
            if newRemaining <= .zero {
                timeWaitRemaining = nil
                state = .closed
            } else {
                timeWaitRemaining = newRemaining
            }
        }

        // A closed connection has nothing left to retransmit *to*. The
        // queue is cleared on every route into `.closed` (`resetConnection()`
        // for an abrupt RST, `discardSendState()` for a graceful close), so
        // this guard is belt-and-braces — but it is what makes "advanceTime
        // after CLOSED emits nothing" true by construction rather than by
        // every clearing site having remembered.
        guard state != .closed else { return }

        guard !retransmissionQueue.isEmpty else { return }

        for index in retransmissionQueue.indices {
            retransmissionQueue[index].timeSinceSend += duration
        }

        guard retransmissionQueue[0].timeSinceSend >= retransmissionTimer.currentRTO else {
            return
        }

        retransmissionTimer.backoff()
        congestionController.onRetransmissionTimeout(
            senderMaximumSegmentSize: senderMaximumSegmentSize,
            flightSize: currentFlightSize()
        )
        emit(retransmitEntry(at: 0))
    }

    /// The RCV.NXT to run RFC 793 §3.9's acceptability test against, or `nil`
    /// for the states §3.9 gives entirely separate processing rules to
    /// (LISTEN, SYN-SENT, CLOSED) — none of which has a meaningful receive
    /// window yet, and each of which validates the one segment shape it
    /// actually accepts in its own handler.
    ///
    /// `.synReceived` is included (RFC 793 §3.9 lists SYN-RECEIVED among the
    /// states the sequence check applies to, and RFC 5961 §3.2 specifically
    /// wants an inbound RST validated there), but this connection doesn't set
    /// `receiveNext` until the handshake completes, so RCV.NXT is derived
    /// from the stored peer ISN — the same `remoteISN + 1` value that
    /// `receiveWhileSynReceived` will later commit to `receiveNext`, and the
    /// value this side's own SYN-ACK already acknowledged.
    private func acceptabilityReceiveNext() -> TCPSequenceNumber? {
        switch state {
        case .listen, .synSent, .closed:
            return nil
        case .synReceived:
            return remoteISN.map { $0 + 1 }
        case .established, .finWait1, .finWait2, .closeWait, .closing, .lastAck, .timeWait:
            return receiveNext
        }
    }

    /// Whether `segment` is the peer retransmitting the SYN that opened this
    /// connection, while this side is still `.synReceived`.
    ///
    /// Such a SYN sits at `remoteISN` — exactly one octet *behind* RCV.NXT —
    /// and so is formally unacceptable under §3.9's test. RFC 793 handles
    /// that by answering it with a bare ACK and relying on the SYN-ACK's own
    /// retransmission timer to eventually get the handshake unstuck; this
    /// stack has no such timer (its only retransmission timer covers
    /// `retransmissionQueue`, which is empty in `.synReceived`), so the
    /// pre-existing behavior — re-answering with the byte-for-byte identical
    /// SYN-ACK, per `receiveWhileSynReceived` — is the only thing here that
    /// actually recovers a lost SYN-ACK, and is deliberately preserved.
    /// It disturbs no state: that handler answers from the *stored*
    /// `remoteISN`, never from this segment's own fields.
    ///
    /// The `.rst` exclusion is what keeps this narrow carve-out from becoming
    /// a general hole in §3.9's check. Nothing about the justification above
    /// contemplates the RST bit riding along: a segment flagged `[.syn, .rst]`
    /// is not a retransmitted opening SYN, it is a reset, and letting it skip
    /// the acceptability test would let a blind, sequence-invalid RST tear
    /// down an in-progress handshake — the very thing running the
    /// acceptability test ahead of the RST branch exists to prevent. Excluded
    /// here rather than inside `receive(_:payload:)`'s condition so the two
    /// things this predicate must be true of (it is a duplicate SYN; it is not
    /// a reset) stay in one place with their shared rationale.
    private func isDuplicateOpeningSyn(_ segment: TCPHeader) -> Bool {
        state == .synReceived && segment.flags.contains(.syn) && !segment.flags.contains(.rst)
    }

    /// RCV.WND for the acceptability test below, expressed in the same units
    /// the *peer* uses when deciding what it may send.
    ///
    /// `advertisedWindow` is the raw 16-bit value this side writes into the
    /// wire field. When window scaling is negotiated, `synAckResponse` also
    /// ships `options.windowScale = localWindowScaleShift` — which instructs
    /// the peer to interpret every window this side advertises as
    /// `advertisedWindow << localWindowScaleShift`. The acceptability test has
    /// to apply that identical reinterpretation, or it rejects (and forces the
    /// peer to retransmit, over and over, as the window creeps forward 64 KB
    /// at a time) exactly the data this side already told the peer it was free
    /// to send.
    ///
    /// The gate is `negotiatedWindowScale != nil` rather than
    /// `localWindowScaleShift != nil` because that is precisely the condition
    /// under which `synAckResponse` attaches the option at all (RFC 7323 §1.3:
    /// scaling takes effect only when *both* the SYN and the SYN-ACK carried
    /// it) — so this check and the advertisement can never disagree. The shift
    /// applied is this side's own `localWindowScaleShift`, not the peer's
    /// `negotiatedWindowScale`: those are two different numbers governing the
    /// two directions, exactly as `localWindowScaleShift`'s doc comment
    /// describes. This is the receive-side mirror of `effectiveReceiverWindow`,
    /// which does the same reinterpretation for the send direction.
    private var effectiveAdvertisedWindow: Int32 {
        guard negotiatedWindowScale != nil, let localWindowScaleShift else {
            return Int32(Self.advertisedWindow)
        }
        // RFC 7323 §2.3 caps the shift at 14 ("the maximum scale exponent is
        // limited to 14"), and requires a receiver of a larger value to use 14
        // instead — so a compliant peer clamps identically, and this matches
        // the `min($0, 14)` clamp `receiveWhileListening` already applies to
        // the peer's offer. It also keeps the arithmetic in range:
        // 65535 << 14 = 1_073_725_440, comfortably inside `Int32`.
        return Int32(Self.advertisedWindow) << Int32(min(localWindowScaleShift, 14))
    }

    /// RFC 793 §3.9's segment-acceptability table ("first check sequence
    /// number"), for the one case this stack can actually be in: RCV.WND is
    /// `effectiveAdvertisedWindow`, a nonzero constant for the life of the
    /// connection (see that property), so the table's two zero-receive-window
    /// rows are unreachable and only the `RCV.WND > 0` rows apply:
    ///
    /// - `SEG.LEN == 0`: `RCV.NXT <= SEG.SEQ < RCV.NXT + RCV.WND`
    /// - `SEG.LEN > 0`: the above, **or**
    ///   `RCV.NXT <= SEG.SEQ + SEG.LEN - 1 < RCV.NXT + RCV.WND`
    ///
    /// SEG.LEN counts SYN and FIN as one octet each (RFC 793 §3.3), which is
    /// why both flags are added to `payload.count` below rather than the
    /// payload length being used on its own.
    ///
    /// Every comparison goes through `TCPSequenceNumber`'s wraparound-correct
    /// operators, never raw `UInt32`, so the window's upper edge stays
    /// correct across the 2^32 boundary.
    private func isAcceptable(_ segment: TCPHeader, payload: [UInt8], receiveNext expected: TCPSequenceNumber) -> Bool {
        let windowEnd = expected + effectiveAdvertisedWindow
        let start = segment.sequenceNumber

        var segmentLength = payload.count
        if segment.flags.contains(.syn) { segmentLength += 1 }
        if segment.flags.contains(.fin) { segmentLength += 1 }

        if start >= expected, start < windowEnd {
            return true
        }
        guard segmentLength > 0 else { return false }

        let last = start + Int32(segmentLength - 1)
        return last >= expected && last < windowEnd
    }

    /// RFC 793 §3.4: on receiving a SYN while `.listen`, record the peer's
    /// ISN and respond with our own SYN, ACK-ing theirs.
    private func receiveWhileListening(_ segment: TCPHeader) {
        guard segment.flags.contains(.syn) else {
            return
        }

        remoteISN = segment.sequenceNumber
        localPort = segment.destinationPort
        remotePort = segment.sourcePort

        // RFC 7323 §1.3/§3.2: both window scaling and timestamps are decided
        // once, right here, from this original SYN alone — negotiation only
        // ever depends on (a) what the peer's SYN offered and (b) this
        // side's own fixed configuration, neither of which changes later, so
        // there's nothing to gain from deferring this to the final
        // handshake ACK. A retransmitted SYN handled later by
        // `receiveWhileSynReceived` never reaches this method again, so
        // these can't be recomputed/disturbed by a duplicate.
        let remoteOfferedWindowScale = segment.options.windowScale.map { min($0, 14) }
        negotiatedWindowScale = (localWindowScaleShift != nil && remoteOfferedWindowScale != nil) ? remoteOfferedWindowScale : nil
        timestampsNegotiated = offersTimestamps && segment.options.timestamp != nil

        state = .synReceived
        emit(synAckResponse(to: segment))
    }

    /// RFC 793 §3.4, SYN-SENT: this side's own SYN was already sent (via the
    /// `#if DEBUG`-only `openActively(...)` test seam below), and the only
    /// segment this state is waiting for is the peer's SYN-ACK — one whose
    /// acknowledgment number correctly acknowledges the SYN we sent
    /// (`localISS + 1`, exactly the bound `receiveWhileSynReceived` checks
    /// for its own final ACK, mirrored here for the opposite side of the
    /// same handshake).
    ///
    /// RFC 7323 §1.3/§3.2 window-scale/timestamps negotiation is decided
    /// here from the peer's SYN-ACK, symmetric to how `receiveWhileListening`
    /// decides it from the peer's original SYN — in both cases, "does the
    /// *other* side's just-arrived segment carry the option, AND did *this*
    /// side itself offer it" is the same two-sided test, just evaluated from
    /// the opposite role.
    ///
    /// Deliberately narrow, matching this task's scope: a bare SYN with no
    /// ACK arriving here (RFC 793 §3.9's simultaneous-open case) is not
    /// handled — no test in this task exercises it, and this stack's public
    /// surface never offers active-open at all outside of this test seam,
    /// so building untested simultaneous-open handling now would be exactly
    /// the kind of speculative, unverified code path prior tasks in this
    /// file were warned against. Any segment that isn't a
    /// correctly-acknowledging SYN-ACK is simply ignored (no response, no
    /// state change).
    private func receiveWhileSynSent(_ segment: TCPHeader) {
        guard segment.flags.contains(.syn), segment.flags.contains(.ack) else { return }
        guard segment.acknowledgmentNumber == localISS + 1 else { return }

        remoteISN = segment.sequenceNumber

        let remoteOfferedWindowScale = segment.options.windowScale.map { min($0, 14) }
        negotiatedWindowScale = (localWindowScaleShift != nil && remoteOfferedWindowScale != nil) ? remoteOfferedWindowScale : nil
        timestampsNegotiated = offersTimestamps && segment.options.timestamp != nil

        state = .established
        // Same RCV.NXT/SND.UNA/SND.NXT/SND.WL1/SND.WL2 initialization as
        // `receiveWhileSynReceived`'s handshake completion — this is the
        // same handshake, just observed from the opposite side.
        receiveNext = segment.sequenceNumber + 1
        sendUnacknowledged = localISS + 1
        sendNext = localISS + 1
        // RFC 793 §3.9 (SYN-SENT, "if the SYN is acked"): SND.WND is set
        // from SEG.WND, and SND.WL1/SND.WL2 from this very segment. Without
        // this, `receiverWindow` stays at its "deliberately generous"
        // `UInt16.max` default until the first established-state ACK, so a
        // peer advertising a small window in its SYN-ACK gets the full
        // initial congestion window blasted at it regardless.
        receiverWindow = Int(segment.window)
        sendWindowUpdateSequence = segment.sequenceNumber
        sendWindowUpdateAck = segment.acknowledgmentNumber

        var ack = TCPHeader(
            sourcePort: localPort,
            destinationPort: remotePort,
            sequenceNumber: sendNext ?? (localISS + 1),
            acknowledgmentNumber: receiveNext ?? TCPSequenceNumber(0)
        )
        ack.flags = [.ack]
        ack.window = Self.advertisedWindow
        ack.options.timestamp = timestampOptionIfNegotiated()
        emit(ack)
    }

    /// RFC 793 §3.4/§3.5 while `.synReceived`:
    /// - A retransmitted SYN (the peer's original SYN-ACK, or its own SYN,
    ///   apparently didn't arrive) gets the identical SYN-ACK response again,
    ///   without re-learning `remoteISN` or otherwise disturbing state.
    /// - An ACK completes the handshake if and only if its acknowledgment
    ///   number equals `localISS + 1` (the next sequence number after our
    ///   SYN, which itself occupies sequence number `localISS`); any other
    ///   ACK value is invalid for this state and gets a reset per §3.4's
    ///   "reset generation" rule: `<SEQ=SEG.ACK><CTL=RST>`.
    private func receiveWhileSynReceived(_ segment: TCPHeader) {
        if segment.flags.contains(.syn) {
            emit(synAckResponse(to: segment))
            return
        }

        guard segment.flags.contains(.ack) else {
            return
        }

        let expectedAcknowledgment = localISS + 1
        guard segment.acknowledgmentNumber == expectedAcknowledgment else {
            var reset = TCPHeader(
                sourcePort: segment.destinationPort,
                destinationPort: segment.sourcePort,
                sequenceNumber: segment.acknowledgmentNumber,
                acknowledgmentNumber: TCPSequenceNumber(0)
            )
            reset.flags = [.rst]
            emit(reset)
            return
        }

        state = .established
        // RCV.NXT starts at the peer's ISN + 1 (the SYN itself occupies one
        // sequence number, per RFC 793 §3.3) — the same value this side's
        // SYN-ACK already acknowledged in `synAckResponse(to:)`. `remoteISN`
        // is guaranteed non-nil here: reaching `.synReceived` (the only way
        // to reach this method) requires having processed an inbound SYN in
        // `receiveWhileListening`, which always sets it.
        receiveNext = (remoteISN ?? segment.sequenceNumber) + 1
        // SND.UNA/SND.NXT start at `localISS + 1`: the SYN we sent (in
        // `synAckResponse(to:)`) occupied sequence number `localISS` itself.
        sendUnacknowledged = localISS + 1
        sendNext = localISS + 1
        // RFC 793 §3.9 (SYN-RECEIVED, "if SND.UNA =< SEG.ACK =< SND.NXT ...
        // enter ESTABLISHED"): SND.WND comes from this final ACK's SEG.WND,
        // and SND.WL1/SND.WL2 from the same segment — the symmetric
        // counterpart of what `receiveWhileSynSent` does with the SYN-ACK.
        // Seeding SND.WL1/SND.WL2 from this segment rather than from the
        // peer's ISN is what makes a *later* update carrying the identical
        // SEG.SEQ (the common case: a peer that has sent no data yet)
        // resolve through §3.9's `SND.WL2 <= SEG.ACK` tie-break rather than
        // being accepted unconditionally.
        receiverWindow = Int(segment.window)
        sendWindowUpdateSequence = segment.sequenceNumber
        sendWindowUpdateAck = segment.acknowledgmentNumber
    }

    /// RFC 793 §3.9 (`SEGMENT ARRIVES`, `ESTABLISHED` state) data-transfer
    /// processing: every inbound segment carrying a payload gets an ACK
    /// back (delegated to `processInboundData`), and every inbound
    /// `.ack`-flagged segment (whether or not it also carries payload)
    /// updates this side's own send state (delegated to
    /// `processInboundAcknowledgment`) — removing newly-acknowledged bytes
    /// from `retransmissionQueue`, feeding the congestion controller and
    /// retransmission timer, and handling duplicate ACKs / SACK-based
    /// retransmission.
    private func receiveWhileEstablished(_ segment: TCPHeader, payload: [UInt8]) {
        let (dataOrFinAck, finConsumed) = processInboundDataAndFin(segment, payload: payload)
        if let dataOrFinAck {
            // Emitted exactly where the pre-stream code appended it to the
            // local `responses` array, which `IPStack` then serialized ahead
            // of anything `processInboundAcknowledgment` produced below — so
            // the wire order (control ACK first, then any data segment the
            // same inbound segment released) is unchanged.
            emit(dataOrFinAck)
        }
        if finConsumed {
            // RFC 793 §3.5: ESTABLISHED, rcv FIN -> send ACK, CLOSE-WAIT.
            // The ACK itself is `dataOrFinAck` above (already covers the
            // FIN's own sequence number, per `processInboundDataAndFin`).
            state = .closeWait
            // The peer's sending direction is now closed for good, so this is
            // `inbound`'s EOF. Safe to call here — and only here, *after*
            // `processInboundDataAndFin` returned — because that method's
            // `defer` has already flushed any payload this same FIN segment
            // carried. See `finishInbound()`.
            finishInbound()
        }

        if segment.flags.contains(.ack) {
            processInboundAcknowledgment(segment, payload: payload)
        }
    }

    /// RFC 793 §3.9's window-update rule: record `segment`'s advertised
    /// window as the peer's current receive window, together with the
    /// SND.WL1/SND.WL2 pair identifying which segment said so.
    ///
    /// Callers MUST have already bounded SEG.ACK to this side's valid range
    /// (`SND.UNA <= SEG.ACK <= SND.NXT`) — that's why this is only ever
    /// invoked from inside `processInboundAcknowledgment`, after its own
    /// range guard, and never directly from a state handler. An out-of-range
    /// SEG.ACK (e.g. a corrupted/adversarial segment whose SEG.ACK is
    /// nowhere near SND.NXT) would otherwise still get to compare its
    /// SEG.SEQ against `sendWindowUpdateSequence` and, since that SEG.SEQ is
    /// essentially arbitrary, very likely "win" the freshness check below and
    /// overwrite SND.WL1/SND.WL2 with equally out-of-range values —
    /// permanently poisoning them, since a real segment's
    /// gradually-advancing SEG.SEQ would then almost never exceed that bogus
    /// value again.
    ///
    /// (Note that the §3.9 acceptability test in `receive(_:payload:)` does
    /// *not* subsume this: it bounds SEG.SEQ, and says nothing whatsoever
    /// about SEG.ACK. A segment can sit squarely inside the receive window
    /// and still carry a nonsense acknowledgment number.)
    ///
    /// The freshness rule itself — `SND.WL1 < SEG.SEQ`, or the
    /// `SND.WL2 <= SEG.ACK` tie-break when `SEG.SEQ == SND.WL1` — stops a
    /// reordered/delayed segment carrying a smaller window from clobbering a
    /// more recent update and incorrectly throttling
    /// `write()`/`flushOutboundBuffer()` on stale information. Comparisons
    /// go through `TCPSequenceNumber`'s operators (never raw `UInt32`), so
    /// this stays correct across sequence-number wraparound.
    private func updateSendWindow(from segment: TCPHeader) {
        guard segment.sequenceNumber > sendWindowUpdateSequence
            || (segment.sequenceNumber == sendWindowUpdateSequence && segment.acknowledgmentNumber >= sendWindowUpdateAck)
        else {
            return
        }
        receiverWindow = Int(segment.window)
        sendWindowUpdateSequence = segment.sequenceNumber
        sendWindowUpdateAck = segment.acknowledgmentNumber
    }

    /// The receive-side half of `receiveWhileEstablished`: in-order data is
    /// staged for `inbound` and advances `receiveNext`, and
    /// out-of-order data is buffered untouched and gets a duplicate ACK for
    /// the current (unchanged) `receiveNext` — the signal RFC 5681 §2's
    /// fast-retransmit logic watches for.
    ///
    /// A segment can also arrive fully behind `receiveNext` (a
    /// retransmission of data already delivered, e.g. because the ACK for it
    /// was lost) — that data is discarded rather than re-delivered, but is
    /// still ACKed at the current cumulative position so the peer learns we
    /// already have it.
    private func processInboundData(_ segment: TCPHeader, payload: [UInt8], expected: TCPSequenceNumber) -> TCPHeader {
        let segmentStart = segment.sequenceNumber
        let segmentEnd = segmentStart + Int32(payload.count)

        if segmentEnd <= expected {
            // Entirely at-or-behind what's already been delivered: a stale
            // retransmission. Discard the payload (nothing new to queue),
            // but still ACK at the current cumulative position.
            return ackResponse(acknowledging: expected, to: segment)
        }

        if segmentStart <= expected {
            // In-order (or partially-overlapping-but-extending-forward):
            // trim off any prefix already covered by `expected`, queue the
            // rest, and advance `receiveNext` past it.
            let alreadyDelivered = Int(expected - segmentStart)
            let newBytes = Array(payload[alreadyDelivered...])
            pendingInboundBytes.append(contentsOf: newBytes)
            var newExpected = expected + Int32(newBytes.count)
            receiveNext = newExpected
            mergeContiguousOutOfOrderSegments()
            newExpected = receiveNext ?? newExpected
            return ackResponse(acknowledging: newExpected, to: segment)
        }

        // `segmentStart > expected`: a genuine gap ahead of what we've seen
        // contiguously so far. Buffer it and re-ACK the last known-good
        // (unchanged) position — a duplicate ACK, per RFC 5681 §2.
        bufferOutOfOrder(sequence: segmentStart, bytes: payload)
        return ackResponse(acknowledging: expected, to: segment)
    }

    /// Folds `segment`'s payload (if any) into the receive queue exactly as
    /// `processInboundData` does, then — if `segment` also carries a FIN —
    /// attempts to consume it too: RFC 793 §3.3 treats FIN as occupying one
    /// more sequence number right after whatever payload preceded it, so the
    /// FIN's own position is `segment.sequenceNumber + payload.count`. If
    /// that position is exactly `receiveNext` *after* the payload above has
    /// already been folded in (i.e. no gap remains between what's been
    /// delivered contiguously so far and the FIN itself), the FIN is
    /// in-order: `receiveNext` advances one further octet past it, and the
    /// single ACK returned covers that new position (superseding whatever
    /// ack the payload-only step above would have produced, since a
    /// cumulative ACK further along already implies acknowledging
    /// everything before it).
    ///
    /// If the FIN's position is still ahead of `receiveNext` (a gap), it is
    /// deliberately left unconsumed: exactly like an out-of-order data
    /// segment, this self-heals once the peer's own retransmission timer
    /// resends the gap-filling data (which will include the FIN again,
    /// since the peer's FIN retransmission necessarily carries the same
    /// unacknowledged bytes it did the first time). No separate "pending
    /// FIN" bookkeeping is needed to make that eventually work, and no test
    /// in this task's scope exercises the out-of-order-FIN path directly.
    ///
    /// Callers (the `.established`/`.finWait1`/`.finWait2` handlers) are
    /// responsible for the state transition itself — this method only
    /// reports whether the FIN was actually consumed (`finConsumed`), since
    /// the transition target differs by caller.
    private func processInboundDataAndFin(_ segment: TCPHeader, payload: [UInt8]) -> (ack: TCPHeader?, finConsumed: Bool) {
        // The single point where reassembled bytes leave for `inbound`. This
        // method (via `processInboundData` and, through it,
        // `mergeContiguousOutOfOrderSegments`) is the *only* thing in this file
        // that stages any, so one flush here covers every delivery path.
        //
        // `defer` rather than a flush at each `return`, because the ordering is
        // load-bearing in both directions and must hold on every exit path:
        // it runs before control returns to the caller, so a caller that
        // reacts to `finConsumed` by ending the stream (see
        // `receiveWhileEstablished`) is guaranteed to see this FIN's own
        // piggybacked payload already yielded, not dropped behind the
        // `finish()`.
        defer { flushInbound() }
        guard let expected = receiveNext else { return (nil, false) }

        var ack: TCPHeader?
        if !payload.isEmpty {
            ack = processInboundData(segment, payload: payload, expected: expected)
        }

        guard segment.flags.contains(.fin) else { return (ack, false) }

        let finPosition = segment.sequenceNumber + Int32(payload.count)
        guard let current = receiveNext, finPosition == current else { return (ack, false) }

        receiveNext = current + 1
        return (ackResponse(acknowledging: current + 1, to: segment), true)
    }

    /// RFC 793 §3.5's ESTABLISHED-side counterpart to `close()`: while
    /// `.closeWait` (the peer already sent its FIN; we haven't sent ours
    /// yet), no inbound segment drives a state transition — that only
    /// happens via the local application calling `close()`, which is exactly
    /// what RFC 793 §3.5's diagram shows (CLOSE-WAIT's only outbound edge is
    /// the local "CLOSE" action).
    ///
    /// The *send* side is very much still live here, though: only the peer's
    /// direction of the stream has closed, so inbound ACKs still acknowledge
    /// this side's outstanding data, still feed the congestion controller and
    /// RTT estimator, and — if `close()` is already pending on a window that
    /// hadn't opened yet — can still be what finally drains
    /// `outboundBuffer` and releases this side's FIN. Discarding them
    /// wholesale (as this handler used to) left `retransmissionQueue` and
    /// `currentFlightSize()` permanently inflated for the rest of the
    /// connection's life.
    private func receiveWhileCloseWait(_ segment: TCPHeader, payload: [UInt8]) {
        guard segment.flags.contains(.ack) else { return }
        processInboundAcknowledgment(segment, payload: payload)
    }

    /// RFC 793 §3.5, FIN-WAIT-1: this side has already sent its own FIN
    /// (via `close()`) and is watching for two independent things that can
    /// arrive together or separately: an ACK covering that FIN (-> FIN-WAIT-2),
    /// and/or the peer's own FIN (-> CLOSING, unless the same segment also
    /// ACKs our FIN, in which case -> TIME-WAIT directly). Processing the ACK
    /// first and the FIN second (rather than a single combined special case)
    /// is what makes a single incoming FIN+ACK-of-our-FIN segment correctly
    /// land in TIME-WAIT without a separate code path: `localFinAcked` is
    /// already `true` by the time `finConsumed` is checked below.
    ///
    /// Ordering note for the stream: `processInboundAcknowledgment` runs
    /// first (it has to — see `localFinAcked` below), so anything it releases
    /// (a retransmission, or buffered data a reopened window now admits) is
    /// yielded before this handler's own ACK of the peer's FIN. The
    /// pre-stream `IPStack` composed those the other way round, putting the
    /// control ACK first; the new order is the one the state machine actually
    /// produces, and both are equally valid on the wire (the two segments
    /// acknowledge independent things in opposite directions).
    private func receiveWhileFinWait1(_ segment: TCPHeader, payload: [UInt8]) {
        var localFinAcked = false
        if segment.flags.contains(.ack) {
            // MUST be evaluated before `processInboundAcknowledgment` runs:
            // that method advances SND.UNA to SEG.ACK, after which the
            // `SEG.ACK > SND.UNA` bound below could no longer distinguish a
            // real new acknowledgment from a duplicate. See
            // `segmentAcknowledgesLocalFin`'s own doc comment.
            localFinAcked = segmentAcknowledgesLocalFin(segment)
            processInboundAcknowledgment(segment, payload: payload)
        }

        let (finAck, finConsumed) = processInboundDataAndFin(segment, payload: payload)
        if let finAck {
            emit(finAck)
        }

        if finConsumed {
            // Same EOF point as `receiveWhileEstablished`'s, for the other two
            // states in which the peer's FIN can still be outstanding. Both
            // targets below (CLOSING and TIME-WAIT) mean the peer's sending
            // direction is closed; which one this lands in depends only on
            // whether *our* FIN has been acknowledged yet, which the receive
            // stream has nothing to do with.
            finishInbound()
            if localFinAcked {
                enterTimeWait()
            } else {
                state = .closing
            }
        } else if localFinAcked {
            state = .finWait2
        }
    }

    /// RFC 793 §3.5, FIN-WAIT-2: this side's FIN has already been ACKed (the
    /// only way to reach this state, via `receiveWhileFinWait1`); the only
    /// remaining thing being waited for is the peer's own FIN.
    ///
    /// Ordering note for the stream, identical to `receiveWhileFinWait1`'s:
    /// `processInboundAcknowledgment` runs first, so anything it releases is
    /// yielded ahead of this handler's own ACK of the peer's FIN, inverting
    /// the "control ACK first, then side-effect data" order the pre-stream
    /// `IPStack` composed. Benign for the same reason — the two segments
    /// acknowledge independent things in opposite directions — and narrower
    /// here than in FIN-WAIT-1: reaching FIN-WAIT-2 means this side's FIN was
    /// acknowledged, which required `emitFinIfFullyFlushed()` to have seen an
    /// empty `outboundBuffer`, so no window-reopening flush can precede the
    /// ACK. Only a fast retransmit can.
    private func receiveWhileFinWait2(_ segment: TCPHeader, payload: [UInt8]) {
        // This side's FIN is already acknowledged, but data sent *before* it
        // may not be (the peer's ACK of the FIN is cumulative and therefore
        // covers it, but a partial ACK could have moved this connection here
        // with a genuinely-outstanding tail). Either way the send side stays
        // managed for as long as the connection exists.
        if segment.flags.contains(.ack) {
            processInboundAcknowledgment(segment, payload: payload)
        }

        let (finAck, finConsumed) = processInboundDataAndFin(segment, payload: payload)
        if let finAck {
            emit(finAck)
        }
        if finConsumed {
            finishInbound()
            enterTimeWait()
        }
    }

    /// RFC 793 §3.5, CLOSING: reached only from FIN-WAIT-1 after this side
    /// has already ACKed the peer's FIN but the peer hasn't yet ACKed this
    /// side's own FIN (the simultaneous-close case). The only remaining
    /// event is that ACK.
    private func receiveWhileClosing(_ segment: TCPHeader, payload: [UInt8]) {
        guard segment.flags.contains(.ack) else { return }
        let localFinAcked = segmentAcknowledgesLocalFin(segment)
        processInboundAcknowledgment(segment, payload: payload)
        guard localFinAcked else { return }
        enterTimeWait()
    }

    /// RFC 793 §3.5, LAST-ACK: reached only after this side (having already
    /// been in CLOSE-WAIT) sent its own FIN via `close()`. The only
    /// remaining event is the peer's ACK of that FIN, which completes the
    /// close.
    private func receiveWhileLastAck(_ segment: TCPHeader, payload: [UInt8]) {
        guard segment.flags.contains(.ack) else { return }
        let localFinAcked = segmentAcknowledgesLocalFin(segment)
        processInboundAcknowledgment(segment, payload: payload)
        guard localFinAcked else { return }
        state = .closed
        discardSendState()
    }

    /// RFC 793 §3.5, TIME-WAIT: this side is only waiting out the 2·MSL
    /// timer (`advanceTime(by:)`) before moving to CLOSED; nothing an
    /// inbound segment could carry changes that outcome (a duplicate FIN
    /// retransmission would, in a fuller implementation, re-ACK and restart
    /// the timer — RFC 793 §3.5 — but no test in this task's scope exercises
    /// that, and getting it wrong risks exactly the kind of state-reentry
    /// bug this task was warned about, so it's left as a documented gap
    /// rather than an untested guess).
    private func receiveWhileTimeWait(_ segment: TCPHeader) {
    }

    /// Whether `segment` is a valid, in-range ACK that covers this side's own
    /// outstanding FIN (`localFinSequence`). Mirrors `processInboundAcknowledgment`'s
    /// own bounding discipline deliberately: the range check
    /// (`ackNumber > una && ackNumber <= nxt`) MUST run — and did run, here,
    /// before — the semantic check (`ackNumber > finSeq`), for the exact
    /// reason `receiveWhileEstablished`'s own comment documents for
    /// SND.WL1/SND.WL2: an out-of-range/malformed ACK number could otherwise
    /// spuriously satisfy "> finSeq" and falsely advance this side's close
    /// sequence (e.g. FIN-WAIT-1 -> FIN-WAIT-2) on a segment that never
    /// legitimately acknowledged anything. Bounding first closes that off:
    /// `ackNumber <= nxt` (SND.NXT) is exactly as tight a ceiling as
    /// `processInboundAcknowledgment` itself uses, so nothing beyond what
    /// this side has actually sent can ever be treated as "covering" the FIN.
    ///
    /// **Deliberately non-mutating**, and deliberately evaluated *before*
    /// `processInboundAcknowledgment` in every caller. This used to advance
    /// `sendUnacknowledged` itself, because it was the only send-side
    /// processing any close state did; now that all five close states route
    /// their ACKs through `processInboundAcknowledgment` (which advances
    /// SND.UNA, drains `retransmissionQueue`, and feeds the congestion
    /// controller and RTT estimator), doing so here as well would either
    /// double-advance SND.UNA or — worse — leave `processInboundAcknowledgment`
    /// seeing `SEG.ACK == SND.UNA` and misreading a perfectly good new
    /// acknowledgment as a duplicate ACK, spuriously driving fast retransmit.
    private func segmentAcknowledgesLocalFin(_ segment: TCPHeader) -> Bool {
        guard let una = sendUnacknowledged, let nxt = sendNext, let finSeq = localFinSequence else { return false }
        let ackNumber = segment.acknowledgmentNumber
        guard ackNumber > una, ackNumber <= nxt else { return false }
        return ackNumber > finSeq
    }

    /// Builds and sends this side's own FIN (RFC 793 §3.3: FIN, like SYN,
    /// occupies one sequence number), recording its position in
    /// `localFinSequence` for `segmentAcknowledgesLocalFin` to later
    /// recognize, advancing `sendNext` past it, and — like every other
    /// sequence-consuming segment this side sends — queuing it for
    /// retransmission.
    ///
    /// That last part matters more for a FIN than for anything else: in
    /// FIN-WAIT-1 and LAST-ACK the FIN is typically the *only* thing in
    /// flight, so if it isn't in `retransmissionQueue` a single dropped FIN
    /// leaves the connection wedged forever — no FIN retransmission, no
    /// FIN-WAIT-2 idle timeout, and no reaping in `IPStack`.
    private func finSegment() -> TCPHeader {
        let sequence = sendNext ?? (localISS + 1)
        localFinSequence = sequence
        sendNext = sequence + 1
        retransmissionQueue.append(OutstandingSegment(sequenceStart: sequence, bytes: [], carriesFin: true))
        return finHeader(sequenceStart: sequence)
    }

    /// Builds the wire form of this side's FIN at `sequenceStart`, without
    /// touching `localFinSequence`/`sendNext`/`retransmissionQueue` — so a
    /// retransmission (`retransmitEntry(at:)`) rebuilds the identical segment
    /// rather than consuming a second sequence number.
    private func finHeader(sequenceStart: TCPSequenceNumber) -> TCPHeader {
        var header = TCPHeader(
            sourcePort: localPort,
            destinationPort: remotePort,
            sequenceNumber: sequenceStart,
            acknowledgmentNumber: receiveNext ?? TCPSequenceNumber(0)
        )
        header.flags = [.fin, .ack]
        header.window = Self.advertisedWindow
        header.options.timestamp = timestampOptionIfNegotiated()
        return header
    }

    /// The window this side actually advertises (RFC 793 §3.7's SEG.WND
    /// field) on every outbound ACK/data/FIN segment this file builds
    /// (`dataSegment`, `ackResponse`, `finSegment`). This connection has no
    /// notion of a bounded receive buffer that could ever need to throttle
    /// the peer -- `outOfOrderSegments` and `inbound`'s own unbounded stream
    /// buffer both grow without limit -- so it always advertises the largest
    /// unscaled value representable,
    /// mirroring `receiverWindow`'s own "deliberately generous" initial
    /// assumption about what the *peer* can accept before any real value
    /// has been observed from them.
    ///
    /// This used to be left unset (defaulting to `TCPHeader`'s `0`) on
    /// every one of those three methods' output -- harmless for Tasks 7-10's
    /// unit tests, every one of which builds and inspects a `TCPConnection`'s
    /// output directly rather than feeding it into a second, real
    /// `TCPConnection`, so nothing ever *consumed* that `0` as a real
    /// flow-control signal. Task 12's loopback integration test is the
    /// first place two real `TCPConnection`s are ever wired directly to
    /// each other, and it surfaced the resulting bug immediately: the
    /// moment a real peer processed one of these segments as an
    /// established-state ACK, RFC 793 §3.9's window-update rule
    /// (`receiveWhileEstablished`) clamped that peer's own `receiverWindow`
    /// straight to `0` -- appearing to have "no room" for anything -- and
    /// permanently blocked it from ever sending another byte, since every
    /// later ACK's `SND.WL1`/`SND.WL2` freshness check would keep accepting
    /// that same `0` as the latest word on the matter.
    private static let advertisedWindow: UInt16 = .max

    /// Enters `.timeWait`, arming the 2·MSL (or test-configured) timer that
    /// `advanceTime(by:)` counts down, and discarding this side's send state.
    ///
    /// Reaching TIME-WAIT means both FINs have been sent *and* acknowledged,
    /// so by definition nothing outstanding remains that a peer could still
    /// want. Clearing here mirrors what `resetConnection()` has always done
    /// for the abrupt (RST) path, and is what stops `advanceTime(by:)` from
    /// retransmitting already-acknowledged data for the rest of the 2·MSL
    /// wait.
    private func enterTimeWait() {
        state = .timeWait
        timeWaitRemaining = timeWaitDuration
        discardSendState()
    }

    /// Drops everything this side was still tracking for transmission.
    /// Called on every graceful route into `.timeWait`/`.closed`, alongside
    /// the abrupt-close equivalent inside `resetConnection()`.
    private func discardSendState() {
        retransmissionQueue = []
        outboundBuffer = []
        closeRequested = false
    }

    /// RFC 793 §3.9: a RST while `.synReceived` on a passively-opened
    /// connection returns it to `.listen`, ready for a new SYN — see
    /// `receive(_:payload:)`'s RST-handling comment for why this differs
    /// from every other synchronized state's "RST -> CLOSED".
    ///
    /// The connection that comes out of this must be indistinguishable from
    /// a freshly constructed one: the next SYN is a *different peer's*
    /// connection attempt, and none of the previous peer's state has any
    /// bearing on it. That includes the per-connection estimators
    /// (`congestionController`, `retransmissionTimer`) and negotiated/observed
    /// values (`receiverWindow`, the two timestamp clocks) as much as the
    /// sequence numbers and buffers — otherwise a connection RST'd after
    /// congestion collapse comes back to LISTEN with `cwnd = 1·SMSS`, a
    /// halved `ssthresh` and a backed-off RTO, and applies all of it to the
    /// next peer.
    ///
    /// (`negotiatedWindowScale`, `timestampsNegotiated` and SND.WL1/SND.WL2
    /// are deliberately *not* reset here: every one of them is recomputed
    /// unconditionally from the next SYN in `receiveWhileListening` /
    /// `receiveWhileSynReceived` before anything reads it.)
    private func returnToListen() {
        state = .listen
        congestionController = TCPCongestionController(senderMaximumSegmentSize: senderMaximumSegmentSize)
        retransmissionTimer = TCPRetransmissionTimer()
        receiverWindow = Int(UInt16.max)
        mostRecentPeerTimestampValue = 0
        nextTimestampValue = 0
        remoteISN = nil
        receiveNext = nil
        sendUnacknowledged = nil
        sendNext = nil
        localFinSequence = nil
        localPort = 0
        remotePort = 0
        pendingInboundBytes = []
        outOfOrderSegments = []
        retransmissionQueue = []
        outboundBuffer = []
        timeWaitRemaining = nil
        closeRequested = false
        // `inbound` is deliberately NOT finished here — see its doc comment.
        // This path is only reachable from `.synReceived`, i.e. before the
        // handshake ever completed, so not one byte can have been delivered
        // on it; the stream is still pristine and is reused for whatever peer
        // connects next, exactly as `outboundPackets` is.
    }

    /// RFC 793 §3.9: an abrupt RST in any synchronized state (ESTABLISHED
    /// and every teardown state) aborts the connection immediately, moving
    /// it to `.closed` and discarding whatever this side had buffered —
    /// undelivered reads, out-of-order data, and anything still outstanding
    /// for retransmission — since none of it will ever be relevant again.
    ///
    /// Also the cleanup half of `abort()` (RFC 793 §3.8's locally-initiated
    /// ABORT), which does everything here and additionally emits an outbound
    /// reset of its own beforehand — deliberately sharing this method rather
    /// than duplicating it, so the two directions can never disagree about
    /// what an aborted connection leaves behind.
    ///
    /// Both this and `returnToListen()` used to also clear
    /// `pendingOutboundSegments`, "un-sending" segments that had been queued
    /// but not yet drained by the caller. There is no equivalent — a segment
    /// yielded to `outboundPackets` is gone — and nothing is lost by that.
    /// The inbound routes into both are only ever reached from
    /// `receive(_:payload:)`'s RST branch, which runs *before* any state
    /// handler and therefore before this call could ever have emitted
    /// anything; `abort()`'s own reset is emitted deliberately, immediately
    /// before calling this, and is exactly the segment that must survive.
    private func resetConnection() {
        state = .closed
        // Cleared *before* `finishInbound()`, so its flush is a deliberate
        // no-op: an abort discards undelivered bytes rather than racing them
        // out ahead of the EOF. (In practice this buffer is always already
        // empty here — `receive(_:payload:)`'s RST branch runs before any
        // state handler, so nothing staged during this call — but the clear
        // has to precede the finish for the intent to be unambiguous.)
        pendingInboundBytes = []
        outOfOrderSegments = []
        retransmissionQueue = []
        outboundBuffer = []
        timeWaitRemaining = nil
        closeRequested = false
        // The connection is over abruptly: no further byte can ever arrive on
        // `inbound`, and a consumer parked in `next()` has to learn that now
        // rather than hang for the life of the process.
        finishInbound()
    }

    /// The send-side half of `receiveWhileEstablished`: updates
    /// `sendUnacknowledged`/`retransmissionQueue` from an inbound ACK,
    /// samples RTT for `TCPRetransmissionTimer` (skipping retransmitted
    /// segments per Karn's algorithm — see `OutstandingSegment.wasRetransmitted`),
    /// feeds `TCPCongestionController`, and — for a duplicate ACK, or a SACK
    /// block identifying a genuinely-missing range — retransmits.
    ///
    /// A "duplicate ACK" here (RFC 5681 §2, simplified to what this stack
    /// tracks) is an `.ack`-flagged segment carrying no payload whose
    /// acknowledgment number doesn't move `sendUnacknowledged` forward,
    /// while data is still outstanding. (RFC 5681 §2 also requires the
    /// advertised window to match the previous ACK's; this stack doesn't
    /// track that condition, a simplification analogous to ones documented
    /// elsewhere in this stack, e.g. `TCPCongestionController`'s `FlightSize`
    /// note.)
    ///
    /// Any resulting outbound data segments go straight to `outboundPackets`,
    /// in the order produced.
    private func processInboundAcknowledgment(_ segment: TCPHeader, payload: [UInt8]) {
        guard let una = sendUnacknowledged, let nxt = sendNext else { return }
        let ackNumber = segment.acknowledgmentNumber

        // RFC 793 §3.9 (`SEGMENT ARRIVES`): "If the ACK acks something not
        // yet sent (SEG.ACK > SND.NXT) then send an ACK, drop the segment,
        // and return." This stack doesn't generate the extra ACK (nothing
        // downstream of this method needs it, and none of this task's tests
        // exercise that reply), but dropping the segment itself is essential
        // — without this guard, a corrupted/malicious ACK number beyond
        // SND.NXT would incorrectly remove genuinely-still-outstanding
        // segments from `retransmissionQueue` and advance `sendUnacknowledged`
        // past `sendNext`, violating SND.UNA <= SND.NXT.
        guard ackNumber <= nxt else { return }

        // RFC 793 §3.9 applies the window update in ESTABLISHED, FIN-WAIT-1,
        // FIN-WAIT-2, CLOSE-WAIT, CLOSING and LAST-ACK alike — i.e. exactly
        // the set of states that route their ACKs through this method — so
        // it lives here rather than in `receiveWhileEstablished`, which is
        // where it used to sit (and where the four close states could never
        // reach it). The `>= una` lower bound deliberately includes
        // SEG.ACK == SND.UNA, a duplicate ACK, matching the duplicate-ACK
        // handling just below that treats that case as legitimate rather
        // than out-of-range.
        if ackNumber >= una {
            updateSendWindow(from: segment)
        }

        guard ackNumber > una else {
            guard payload.isEmpty, ackNumber == una, !retransmissionQueue.isEmpty else {
                return
            }
            for retransmission in processDuplicateAcknowledgment(sackBlocks: segment.options.selectiveAcks) {
                emit(retransmission)
            }
            return
        }

        // New cumulative ACK: remove every fully-covered outstanding
        // segment, sampling RTT from the first one Karn's algorithm doesn't
        // disqualify.
        var newlyAckedBytes = 0
        var sampledRoundTrip: Duration?

        // `sequenceEnd` (not `sequenceStart + bytes.count`) so that a queued
        // FIN — which occupies one sequence number while carrying no payload
        // — is only removed by an ACK that actually covers it.
        while let first = retransmissionQueue.first, first.sequenceEnd <= ackNumber {
            retransmissionQueue.removeFirst()
            newlyAckedBytes += first.bytes.count
            if !first.wasRetransmitted, sampledRoundTrip == nil {
                sampledRoundTrip = first.timeSinceSend
            }
        }

        // A FIN entry can never reach here: its span is exactly one sequence
        // number, so any `ackNumber` past its start already covered it above.
        if let first = retransmissionQueue.first, !first.carriesFin, ackNumber > first.sequenceStart {
            // A partial ACK of the new head-of-queue segment (e.g. only part
            // of a SACK-retransmitted segment was actually needed) — trim
            // the acknowledged prefix rather than dropping the whole entry.
            let ackedPrefix = Int(ackNumber - first.sequenceStart)
            newlyAckedBytes += ackedPrefix
            retransmissionQueue[0].bytes.removeFirst(ackedPrefix)
            retransmissionQueue[0].sequenceStart = ackNumber
        }

        sendUnacknowledged = ackNumber

        if let sampledRoundTrip {
            retransmissionTimer.recordRoundTrip(sampledRoundTrip)
        }
        if newlyAckedBytes > 0 {
            congestionController.onAckReceived(bytesAcked: newlyAckedBytes, senderMaximumSegmentSize: senderMaximumSegmentSize)
        }

        flushOutboundBuffer()
        // The flush above is the only place outside `close()` where
        // `outboundBuffer` shrinks, so it's the only place a close that was
        // waiting on the send window can become sendable. Ordered after the
        // flush, never before: the FIN must take the sequence number
        // *following* everything that flush just queued — and, now that both
        // leave through the same stream, must also be *yielded* after it.
        if let fin = emitFinIfFullyFlushed() {
            emit(fin)
        }
    }

    /// RFC 5681 §3.2's fast-retransmit trigger: on the 3rd consecutive
    /// duplicate ACK, retransmit without waiting for the RTO. If the peer's
    /// ACK carried SACK blocks (RFC 2018 §3), those describe exactly which
    /// ranges of the outstanding window it has actually received out of
    /// order — everything *not* covered by them is genuinely missing, so
    /// only those ranges are resent (RFC 6675's SACK-based loss recovery)
    /// rather than the classic Reno behavior of blindly resending just the
    /// oldest unacked segment. If SACK blocks are present but happen not to
    /// identify any queued segment as missing, this falls back to the
    /// classic behavior anyway, so a fast-retransmit signal never silently
    /// results in nothing being resent.
    private func processDuplicateAcknowledgment(sackBlocks: [(TCPSequenceNumber, TCPSequenceNumber)]) -> [TCPOutboundSegment] {
        let shouldRetransmit = congestionController.onDuplicateAck(flightSize: currentFlightSize())
        guard shouldRetransmit else { return [] }

        if !sackBlocks.isEmpty {
            let sackRetransmissions = retransmitMissingRanges(sackBlocks: sackBlocks)
            if !sackRetransmissions.isEmpty {
                return sackRetransmissions
            }
        }

        guard !retransmissionQueue.isEmpty else { return [] }
        return [retransmitEntry(at: 0)]
    }

    /// RFC 6675's SACK-based loss recovery, simplified to this stack's
    /// needs: an outstanding segment is retransmitted only if no SACK block
    /// the peer just reported fully covers its byte range — i.e. only
    /// genuinely-missing data is resent, not every unacknowledged segment
    /// still sitting in `retransmissionQueue`.
    ///
    /// Before trusting any block, discards ones whose `right` edge lies
    /// beyond `SND.NXT` (`sendNext`) — a legitimate peer can never SACK data
    /// this side hasn't sent yet, so a block claiming otherwise is
    /// malformed/adversarial. Without this check, such a block could cause a
    /// genuinely-missing range to be (wrongly) treated as covered by
    /// `isFullyCovered` and silently skipped instead of retransmitted.
    private func retransmitMissingRanges(sackBlocks: [(TCPSequenceNumber, TCPSequenceNumber)]) -> [TCPOutboundSegment] {
        guard !sackBlocks.isEmpty, let nxt = sendNext else { return [] }

        let validSackBlocks = sackBlocks.filter { _, right in right <= nxt }

        var responses: [TCPOutboundSegment] = []
        for index in retransmissionQueue.indices {
            let entry = retransmissionQueue[index]
            guard !isFullyCovered(entry.sequenceStart, entry.sequenceEnd, by: validSackBlocks) else { continue }
            responses.append(retransmitEntry(at: index))
        }
        return responses
    }

    /// Whether some single SACK block in `sackBlocks` fully contains the
    /// range `[start, end)`. Callers are expected to have already filtered
    /// `sackBlocks` down to ones trustworthy per RFC 2018 §3 (i.e.
    /// `right <= SND.NXT` — see `retransmitMissingRanges`) before calling
    /// this; it does no validation of its own.
    private func isFullyCovered(_ start: TCPSequenceNumber, _ end: TCPSequenceNumber, by sackBlocks: [(TCPSequenceNumber, TCPSequenceNumber)]) -> Bool {
        for (left, right) in sackBlocks {
            if left <= start, end <= right {
                return true
            }
        }
        return false
    }

    /// Marks the outstanding segment at `index` as retransmitted (disabling
    /// it as an RTT-sample source per Karn's algorithm, and restarting its
    /// own overdue-since-last-sent clock) and rebuilds it as an outbound
    /// segment.
    @discardableResult
    private func retransmitEntry(at index: Int) -> TCPOutboundSegment {
        retransmissionQueue[index].wasRetransmitted = true
        retransmissionQueue[index].timeSinceSend = .zero
        let entry = retransmissionQueue[index]
        // A queued FIN has to be rebuilt as a FIN, not as the zero-length
        // data segment `dataSegment` would produce — which would carry no
        // sequence-consuming flag at all and so could never be acknowledged.
        if entry.carriesFin {
            return TCPOutboundSegment(header: finHeader(sequenceStart: entry.sequenceStart), payload: [])
        }
        return dataSegment(sequenceStart: entry.sequenceStart, bytes: entry.bytes)
    }

    /// Sends as many `senderMaximumSegmentSize`-sized chunks of
    /// `outboundBuffer` as the current send window — `min(receiverWindow,
    /// congestionWindow)` minus bytes already in flight — allows, queuing
    /// each as a new outstanding (unacknowledged) segment. Whatever doesn't
    /// fit stays buffered for a later call (from `write()`, or from
    /// `processInboundAcknowledgment(_:payload:)` once an ACK frees up
    /// window space).
    ///
    /// The segments are collected locally and only yielded once the loop has
    /// finished and `sendNext` has been committed — deliberately preserving
    /// the pre-stream code's emission point (its `return responses`, which
    /// sat after that same assignment) rather than yielding inline from
    /// inside the loop.
    private func flushOutboundBuffer() {
        guard var cursor = sendNext else { return }
        var responses: [TCPOutboundSegment] = []

        while !outboundBuffer.isEmpty {
            let allowedWindow = min(effectiveReceiverWindow, congestionController.congestionWindow)
            let available = allowedWindow - currentFlightSize()
            guard available > 0 else { break }

            let chunkSize = min(available, outboundBuffer.count, senderMaximumSegmentSize)
            guard chunkSize > 0 else { break }

            let chunk = Array(outboundBuffer.prefix(chunkSize))
            outboundBuffer.removeFirst(chunkSize)

            retransmissionQueue.append(OutstandingSegment(sequenceStart: cursor, bytes: chunk))
            responses.append(dataSegment(sequenceStart: cursor, bytes: chunk))
            cursor = cursor + Int32(chunk.count)
        }

        sendNext = cursor
        for response in responses {
            emit(response)
        }
    }

    /// The peer's advertised receive window (`receiverWindow`, the raw wire
    /// value stored from `segment.window`), reinterpreted per RFC 7323
    /// §2.2's window-scale negotiation: left-shifted by `negotiatedWindowScale`
    /// when scaling was actually negotiated (both this side's SYN-ACK and the
    /// peer's SYN carried the Window Scale option), or used completely
    /// unshifted otherwise. `receiverWindow` itself (and `segment.window`,
    /// the wire field it came from) is never mutated by this — this is
    /// purely a computed *interpretation* of that stored value, exactly as
    /// the brief requires, so `receiveWhileEstablished`'s RFC 793 §3.9
    /// window-update freshness logic (which reads and writes the raw
    /// `receiverWindow`) is completely untouched by window scaling.
    ///
    /// This is the only consumer that needs the scaled value —
    /// `flushOutboundBuffer()`'s send-window calculation — so it's exposed
    /// as a computed property rather than eagerly maintaining a second
    /// stored field that could drift out of sync with `receiverWindow`.
    private var effectiveReceiverWindow: Int {
        guard let negotiatedWindowScale else { return receiverWindow }
        return receiverWindow << Int(negotiatedWindowScale)
    }

    /// Builds this side's next outbound RFC 7323 §3 Timestamps option, if
    /// (and only if) `timestampsNegotiated`: a strictly-increasing TSval
    /// (`nextTimestampValue`, incremented on every call) and a TSecr
    /// echoing `mostRecentPeerTimestampValue`. Returns `nil` (omitting the
    /// option entirely) when timestamps weren't negotiated, which is also
    /// why `nextTimestampValue` is only ever incremented from inside this
    /// method — a connection that never negotiates timestamps never
    /// advances (or even reads) it.
    private func timestampOptionIfNegotiated() -> (value: UInt32, echoReply: UInt32)? {
        guard timestampsNegotiated else { return nil }
        let value = nextTimestampValue
        nextTimestampValue &+= 1
        return (value: value, echoReply: mostRecentPeerTimestampValue)
    }

    /// The real `FlightSize` (RFC 5681) this connection currently has
    /// outstanding: the sum of every not-yet-acknowledged byte actually
    /// sitting in `retransmissionQueue`. Fed to `TCPCongestionController`'s
    /// `flightSize` parameters instead of approximating it from `cwnd` — see
    /// that type's file-level `FlightSize` note.
    private func currentFlightSize() -> Int {
        retransmissionQueue.reduce(0) { $0 + $1.bytes.count }
    }

    /// Builds an outbound data segment for `bytes` starting at
    /// `sequenceStart`, carrying whatever this side would currently ACK
    /// (`receiveNext`) so every segment we send remains a valid ACK too, per
    /// TCP's convention that essentially every post-handshake segment has
    /// `.ack` set.
    private func dataSegment(sequenceStart: TCPSequenceNumber, bytes: [UInt8]) -> TCPOutboundSegment {
        var header = TCPHeader(
            sourcePort: localPort,
            destinationPort: remotePort,
            sequenceNumber: sequenceStart,
            acknowledgmentNumber: receiveNext ?? TCPSequenceNumber(0)
        )
        header.flags = [.ack]
        header.window = Self.advertisedWindow
        header.options.timestamp = timestampOptionIfNegotiated()
        return TCPOutboundSegment(header: header, payload: bytes)
    }

    /// Inserts (or, if a segment at the same starting sequence number is
    /// already buffered, replaces) an out-of-order segment, keeping
    /// `outOfOrderSegments` sorted ascending by sequence number.
    private func bufferOutOfOrder(sequence: TCPSequenceNumber, bytes: [UInt8]) {
        if let existingIndex = outOfOrderSegments.firstIndex(where: { $0.sequence == sequence }) {
            outOfOrderSegments[existingIndex] = (sequence, bytes)
            return
        }
        outOfOrderSegments.append((sequence, bytes))
        outOfOrderSegments.sort { $0.sequence < $1.sequence }
    }

    /// After `receiveNext` advances, repeatedly checks the (sorted)
    /// out-of-order buffer for a segment that is now contiguous with (or
    /// overlaps) `receiveNext`, folding it into `pendingInboundBytes` and advancing
    /// `receiveNext` again — looping so that multiple buffered segments
    /// chained back-to-back all get merged in one call, not just a single
    /// gap's worth.
    ///
    /// Because `outOfOrderSegments` is sorted ascending, the first entry
    /// satisfying `sequence <= receiveNext` (if any) is always the
    /// lowest-sequence one — exactly the one that could be contiguous next;
    /// if even that one isn't, none further ahead can be either.
    private func mergeContiguousOutOfOrderSegments() {
        while let expected = receiveNext,
            let index = outOfOrderSegments.firstIndex(where: { $0.sequence <= expected })
        {
            let (sequence, bytes) = outOfOrderSegments[index]
            let end = sequence + Int32(bytes.count)
            outOfOrderSegments.remove(at: index)

            if end <= expected {
                // Stale: fully covered by data already delivered. Drop it
                // and keep looking (an even-older duplicate could still be
                // sitting behind it in a pathological retransmission burst).
                continue
            }

            let alreadyDelivered = Int(expected - sequence)
            let newBytes = Array(bytes[alreadyDelivered...])
            pendingInboundBytes.append(contentsOf: newBytes)
            receiveNext = expected + Int32(newBytes.count)
        }
    }

    /// Builds a bare-ACK response to an inbound data segment, acknowledging
    /// cumulative sequence number `ack` (either the newly-advanced
    /// `receiveNext`, for in-order data, or the unchanged one, for a
    /// duplicate ACK). If out-of-order data is currently buffered, attaches
    /// SACK blocks (RFC 2018 §3) describing exactly the ranges held, so the
    /// peer's own retransmission logic can (per RFC 6675) resend only what's
    /// genuinely still missing rather than the whole window.
    private func ackResponse(acknowledging ack: TCPSequenceNumber, to segment: TCPHeader) -> TCPHeader {
        var response = TCPHeader(
            sourcePort: segment.destinationPort,
            destinationPort: segment.sourcePort,
            sequenceNumber: sendNext ?? (localISS + 1),
            acknowledgmentNumber: ack
        )
        response.flags = [.ack]
        response.window = Self.advertisedWindow
        if !outOfOrderSegments.isEmpty {
            response.options.selectiveAcks = outOfOrderSegments.map { entry in
                (entry.sequence, entry.sequence + Int32(entry.bytes.count))
            }
        }
        response.options.timestamp = timestampOptionIfNegotiated()
        return response
    }

    /// Builds the SYN-ACK response to an inbound SYN: sequence number is our
    /// ISS (this is the first octet of our own byte stream, per RFC 793
    /// §3.3), acknowledgment number is the peer's SYN sequence number + 1
    /// (per §3.4, since a SYN itself "consumes" one sequence number).
    ///
    /// Uses the stored `remoteISN` (not `segment.sequenceNumber`) so that a
    /// retransmitted SYN's response is byte-for-byte identical regardless of
    /// which SYN segment it's answering.
    private func synAckResponse(to segment: TCPHeader) -> TCPHeader {
        var response = TCPHeader(
            sourcePort: segment.destinationPort,
            destinationPort: segment.sourcePort,
            sequenceNumber: localISS,
            acknowledgmentNumber: (remoteISN ?? segment.sequenceNumber) + 1
        )
        response.flags = [.syn, .ack]
        // A real client sets its own SND.WND from this SYN-ACK, so leaving
        // the field at `TCPHeader`'s default `0` tells it we can't receive
        // anything at all — blocking it from sending until it burns a
        // zero-window-probe timeout waiting for a later ACK from us.
        response.window = Self.advertisedWindow
        // RFC 7323 §1.3/§3.2: both options are only ever attached here when
        // this SYN-ACK's own negotiation outcome — decided already, in
        // `receiveWhileListening`, from the peer's original SYN — actually
        // succeeded. Window Scale's payload is this side's *own* offered
        // shift (`localWindowScaleShift`), not `negotiatedWindowScale` (the
        // peer's shift) — see `localWindowScaleShift`'s doc comment for why
        // those are two different numbers.
        if negotiatedWindowScale != nil {
            response.options.windowScale = localWindowScaleShift
        }
        response.options.timestamp = timestampOptionIfNegotiated()
        return response
    }

    #if DEBUG
    /// Test-only active-open helper (RFC 793 §3.4). This stack's public API
    /// only ever models passive opens — terminating inbound connections
    /// (see the file-level doc comment and the design doc's explicit
    /// out-of-scope note on an "outbound-client stack role") — so this is
    /// deliberately not `public`, and compiled only into debug builds,
    /// reachable only via `@testable import` from this module's own test
    /// target, exactly like `debugCurrentRTO`/`debugEffectiveReceiverWindow`
    /// below.
    ///
    /// Its sole purpose is Task 12's loopback integration test: without a
    /// real second `TCPConnection` able to actually *initiate* a handshake,
    /// there is no way to exercise the real `receive(_:payload:)` code on
    /// both sides of a connection with real generated segments — a
    /// connection stuck in `.listen` fed the *other* side's real SYN-ACK
    /// would misinterpret its SYN flag as a fresh inbound connection
    /// attempt, per `receiveWhileListening`, rather than completing an
    /// active-open handshake.
    ///
    /// Sets `localPort`/`remotePort` (learned, for a passive open, from the
    /// peer's SYN in `receiveWhileListening`; there is no peer segment to
    /// learn them from here, so the caller supplies them directly), moves
    /// `state` to `.synSent`, and returns the initial SYN — mirroring
    /// `synAckResponse(to:)`'s style for how a control segment gets built,
    /// including offering this side's own Window Scale/Timestamps options
    /// exactly as `receiveWhileListening` learns them from an inbound SYN.
    ///
    /// Note the Timestamps option here is built directly (`nextTimestampValue`
    /// echoing back `0`) rather than via `timestampOptionIfNegotiated()`:
    /// that helper is gated on `timestampsNegotiated`, which is only decided
    /// once the peer's SYN-ACK arrives (`receiveWhileSynSent`) — this SYN is
    /// sent *before* that, so using the helper here would always yield `nil`
    /// even when `offersTimestamps` is `true`.
    func openActively(localPort: UInt16, remotePort: UInt16) -> TCPHeader {
        self.localPort = localPort
        self.remotePort = remotePort
        state = .synSent

        var syn = TCPHeader(
            sourcePort: localPort,
            destinationPort: remotePort,
            sequenceNumber: localISS,
            acknowledgmentNumber: TCPSequenceNumber(0)
        )
        syn.flags = [.syn]
        syn.window = Self.advertisedWindow
        if localWindowScaleShift != nil {
            syn.options.windowScale = localWindowScaleShift
        }
        if offersTimestamps {
            syn.options.timestamp = (value: nextTimestampValue, echoReply: 0)
            nextTimestampValue &+= 1
        }
        return syn
    }

    /// Test-only seam exposing the internal RTO estimate, so tests can
    /// verify Karn's algorithm (see `OutstandingSegment.wasRetransmitted`'s
    /// doc comment): that an ACK covering a retransmitted segment never
    /// feeds its (ambiguous) elapsed time to
    /// `TCPRetransmissionTimer.recordRoundTrip(_:)`. Not `public`, and
    /// compiled only into debug builds — reachable only via `@testable
    /// import` from this module's own test target, matching
    /// `TCPCongestionController.forceCongestionAvoidance(cwnd:ssthresh:)`'s
    /// precedent.
    var debugCurrentRTO: Duration { retransmissionTimer.currentRTO }

    /// Test-only seam exposing the RFC 7323 §2.2 window-scale-adjusted send
    /// window, so tests can verify the scaling itself directly rather than
    /// only inferring it from how many bytes `write()` happens to let
    /// through (which also depends on `TCPCongestionController`'s cwnd, a
    /// second, unrelated cap on the same `write()` behavior).
    var debugEffectiveReceiverWindow: Int { effectiveReceiverWindow }
    #endif
}

/// An outbound TCP segment paired with its actual payload bytes.
///
/// `TCPHeader` alone has no field for payload, so it can't be the element
/// type of `TCPConnection.outboundPackets`: that one stream carries both the
/// payload-free control segments (ACK/SYN-ACK/RST/FIN) and the real data
/// segments `write(_:)` and the retransmission paths produce. Control
/// segments simply travel with an empty `payload`.
public struct TCPOutboundSegment: Sendable, Equatable {
    public let header: TCPHeader
    public let payload: [UInt8]

    public init(header: TCPHeader, payload: [UInt8]) {
        self.header = header
        self.payload = payload
    }
}
