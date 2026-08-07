/// A single TCP connection's state machine (RFC 793 §3.2 / §3.5).
///
/// This type is the pure state-machine core of the stack: `receive(_:payload:)`
/// is a pure function of the connection's current state plus the inbound
/// segment, returning the outbound response segment(s) to send — it performs
/// no I/O itself. Wiring those responses to actual packet transmission (and
/// dispatching inbound segments from a socket/interface to the right
/// connection) is `IPStack`'s job (Task 9), not this type's.
///
/// This task (7) implements only the passive-open 3-way handshake: `.listen`
/// → `.synReceived` → `.established`. The remaining `State` cases
/// (`.finWait1`, `.finWait2`, `.closeWait`, `.closing`, `.lastAck`,
/// `.timeWait`, `.closed`) are declared now because they're part of this
/// type's contracted public interface, but `receive(_:payload:)` never
/// transitions into them yet — that's data transfer (Task 8) and teardown
/// (Task 10)'s job.
///
/// Modeled as an actor (rather than a plain struct) because later tasks wire
/// this type to real packet I/O and retransmission timers, both of which
/// need a connection's state mutated safely from concurrent contexts (e.g. a
/// timer firing while a packet is being processed).
public actor TCPConnection {
    /// RFC 793 §3.2's connection states.
    public enum State: Equatable, Sendable {
        case listen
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

    /// In-order bytes that have been delivered from the wire but not yet
    /// handed to the application via `read()`.
    private var readQueue: [UInt8] = []

    /// Creates a connection in `.listen` state (a passive open, RFC 793
    /// §3.5), ready to receive an inbound SYN.
    ///
    /// - Parameter localISS: This side's initial send sequence number for
    ///   the connection.
    public init(localISS: TCPSequenceNumber) {
        self.state = .listen
        self.localISS = localISS
        self.remoteISN = nil
        self.receiveNext = nil
    }

    /// Processes one inbound segment against the connection's current state,
    /// returning the outbound response segment(s) (if any) to send.
    ///
    /// Pure function of `state` + `segment` — performs no I/O; the caller is
    /// responsible for actually transmitting whatever segments are returned.
    public func receive(_ segment: TCPHeader, payload: [UInt8]) -> [TCPHeader] {
        switch state {
        case .listen:
            return receiveWhileListening(segment)
        case .synReceived:
            return receiveWhileSynReceived(segment)
        case .established:
            return receiveWhileEstablished(segment, payload: payload)
        case .finWait1, .finWait2, .closeWait, .closing, .lastAck, .timeWait, .closed:
            // Teardown is Task 10's job.
            return []
        }
    }

    /// Returns, and clears, whatever in-order bytes have been delivered but
    /// not yet read.
    ///
    /// Non-blocking: returns `nil` immediately if nothing is available yet,
    /// rather than suspending until data arrives. The brief's Interfaces
    /// section describes a future async-waiting design for this method
    /// ("waits if none yet") for `IPStack` (Task 9) to build on, but none of
    /// this task's required tests exercise that waiting behavior — one
    /// (`buffers an out-of-order segment...`) specifically requires `read()`
    /// to return immediately (`nil`/empty) when nothing is deliverable yet,
    /// which a blocking implementation would hang on. Adding a
    /// continuation/`AsyncStream`-based wait now, untested, would be exactly
    /// the "speculative untested code path" prior reviews have flagged;
    /// left for whichever task actually needs and can test that behavior.
    public func read() async -> [UInt8]? {
        guard !readQueue.isEmpty else { return nil }
        let data = readQueue
        readQueue = []
        return data
    }

    /// RFC 793 §3.4: on receiving a SYN while `.listen`, record the peer's
    /// ISN and respond with our own SYN, ACK-ing theirs.
    private func receiveWhileListening(_ segment: TCPHeader) -> [TCPHeader] {
        guard segment.flags.contains(.syn) else {
            return []
        }

        remoteISN = segment.sequenceNumber
        state = .synReceived
        return [synAckResponse(to: segment)]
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
    private func receiveWhileSynReceived(_ segment: TCPHeader) -> [TCPHeader] {
        if segment.flags.contains(.syn) {
            return [synAckResponse(to: segment)]
        }

        guard segment.flags.contains(.ack) else {
            return []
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
            return [reset]
        }

        state = .established
        // RCV.NXT starts at the peer's ISN + 1 (the SYN itself occupies one
        // sequence number, per RFC 793 §3.3) — the same value this side's
        // SYN-ACK already acknowledged in `synAckResponse(to:)`. `remoteISN`
        // is guaranteed non-nil here: reaching `.synReceived` (the only way
        // to reach this method) requires having processed an inbound SYN in
        // `receiveWhileListening`, which always sets it.
        receiveNext = (remoteISN ?? segment.sequenceNumber) + 1
        return []
    }

    /// RFC 793 §3.9 (`SEGMENT ARRIVES`, `ESTABLISHED` state) data-transfer
    /// processing, restricted to what this task needs: every inbound
    /// segment carrying a payload gets an ACK back, in-order data is
    /// appended to the read queue and advances `receiveNext`, and
    /// out-of-order data is buffered untouched and gets a duplicate ACK for
    /// the current (unchanged) `receiveNext` — the signal RFC 5681 §2's
    /// fast-retransmit logic watches for.
    ///
    /// A segment can also arrive fully behind `receiveNext` (a
    /// retransmission of data already delivered, e.g. because the ACK for it
    /// was lost) — that data is discarded rather than re-delivered, but is
    /// still ACKed at the current cumulative position so the peer learns we
    /// already have it.
    ///
    /// Pure segments with no payload (bare ACKs, keepalives) aren't part of
    /// this task's brief or tests and are left unhandled (no response) —
    /// FIN/window-update handling is later tasks' territory.
    private func receiveWhileEstablished(_ segment: TCPHeader, payload: [UInt8]) -> [TCPHeader] {
        guard let expected = receiveNext, !payload.isEmpty else {
            return []
        }

        let segmentStart = segment.sequenceNumber
        let segmentEnd = segmentStart + Int32(payload.count)

        if segmentEnd <= expected {
            // Entirely at-or-behind what's already been delivered: a stale
            // retransmission. Discard the payload (nothing new to queue),
            // but still ACK at the current cumulative position.
            return [ackResponse(acknowledging: expected, to: segment)]
        }

        if segmentStart <= expected {
            // In-order (or partially-overlapping-but-extending-forward):
            // trim off any prefix already covered by `expected`, queue the
            // rest, and advance `receiveNext` past it.
            let alreadyDelivered = Int(expected - segmentStart)
            let newBytes = Array(payload[alreadyDelivered...])
            readQueue.append(contentsOf: newBytes)
            var newExpected = expected + Int32(newBytes.count)
            receiveNext = newExpected
            mergeContiguousOutOfOrderSegments()
            newExpected = receiveNext ?? newExpected
            return [ackResponse(acknowledging: newExpected, to: segment)]
        }

        // `segmentStart > expected`: a genuine gap ahead of what we've seen
        // contiguously so far. Buffer it and re-ACK the last known-good
        // (unchanged) position — a duplicate ACK, per RFC 5681 §2.
        bufferOutOfOrder(sequence: segmentStart, bytes: payload)
        return [ackResponse(acknowledging: expected, to: segment)]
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
    /// overlaps) `receiveNext`, folding it into `readQueue` and advancing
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
            readQueue.append(contentsOf: newBytes)
            receiveNext = expected + Int32(newBytes.count)
        }
    }

    /// Builds a bare-ACK response to an inbound data segment, acknowledging
    /// cumulative sequence number `ack` (either the newly-advanced
    /// `receiveNext`, for in-order data, or the unchanged one, for a
    /// duplicate ACK).
    private func ackResponse(acknowledging ack: TCPSequenceNumber, to segment: TCPHeader) -> TCPHeader {
        var response = TCPHeader(
            sourcePort: segment.destinationPort,
            destinationPort: segment.sourcePort,
            // This task doesn't yet track outgoing data (that's `write()`'s
            // job, deferred — see the file-level notes); the only sequence
            // number this side has sent so far is its SYN, which occupies
            // `localISS`, so the next octet it would send is `localISS + 1`.
            sequenceNumber: localISS + 1,
            acknowledgmentNumber: ack
        )
        response.flags = [.ack]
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
        return response
    }
}
