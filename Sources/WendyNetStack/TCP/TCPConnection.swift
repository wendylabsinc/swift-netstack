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

    /// Creates a connection in `.listen` state (a passive open, RFC 793
    /// §3.5), ready to receive an inbound SYN.
    ///
    /// - Parameter localISS: This side's initial send sequence number for
    ///   the connection.
    public init(localISS: TCPSequenceNumber) {
        self.state = .listen
        self.localISS = localISS
        self.remoteISN = nil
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
        case .established, .finWait1, .finWait2, .closeWait, .closing, .lastAck, .timeWait, .closed:
            // Data transfer (Task 8) and teardown (Task 10) territory.
            return []
        }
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
        return []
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
