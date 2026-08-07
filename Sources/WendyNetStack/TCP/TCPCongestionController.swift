/// Implements RFC 5681's Reno congestion control state machine for a TCP
/// sender: slow start, congestion avoidance, fast retransmit, and fast
/// recovery.
///
/// This type tracks only `cwnd`, `ssthresh`, and the duplicate-ACK count
/// needed for fast retransmit — it has no notion of packets, sequence
/// numbers, or real time, which makes it fast and deterministic to test in
/// isolation. The caller (e.g. `TCPConnection`) is responsible for feeding
/// it ACK / duplicate-ACK / retransmission-timeout events as they occur on
/// the wire, and for actually retransmitting when `onDuplicateAck()` or
/// `onRetransmissionTimeout(senderMaximumSegmentSize:)` says to.
///
/// `FlightSize` note: RFC 5681 §3.2 step 2 and the RTO-timeout handling in
/// §3.1 both compute the new `ssthresh` from `FlightSize` — the amount of
/// data actually outstanding in the network, not `cwnd` itself. RFC 5681
/// §3.1 explicitly flags substituting `cwnd` for `FlightSize` as "an easy
/// mistake to make," since in some implementations `cwnd` can grow past
/// what's actually in flight (e.g. while the sender is application-limited).
/// This type has no notion of packets or sequence numbers of its own, so
/// `onDuplicateAck(flightSize:)` and
/// `onRetransmissionTimeout(senderMaximumSegmentSize:flightSize:)` both take
/// `flightSize` as an explicit parameter, supplied by the caller from its
/// own real bytes-in-flight accounting (`TCPConnection`'s retransmission
/// queue), rather than approximating it from `cwnd` internally.
public struct TCPCongestionController: Sendable {
    /// Congestion window in bytes: a sender-side limit on how much
    /// unacknowledged data may be outstanding on the connection.
    public private(set) var congestionWindow: Int

    /// Slow start threshold in bytes. Per RFC 5681 §3.1: "The slow start
    /// algorithm is used when cwnd < ssthresh, while the congestion
    /// avoidance algorithm is used when cwnd > ssthresh. When cwnd and
    /// ssthresh are equal, the sender may use either" — this type picks
    /// congestion avoidance for that equal case.
    public private(set) var slowStartThreshold: Int

    /// The most recently observed sender maximum segment size (SMSS).
    /// Cached so `onDuplicateAck()` — which, per its interface, isn't handed
    /// one directly — has a value to inflate/deflate `cwnd` by.
    private var senderMaximumSegmentSize: Int

    /// Number of consecutive duplicate ACKs seen since the last ACK that
    /// acknowledged new data. Reset by any new-data ACK or timeout.
    private var duplicateAckCount: Int = 0

    /// Whether fast recovery (RFC 5681 §3.2 steps 3-6) is currently active.
    private var isInFastRecovery: Bool = false

    /// Creates a controller starting in slow start with RFC 5681 §3.1's
    /// tiered initial window (IW), and an arbitrarily high initial
    /// `ssthresh` per §3.1: "The initial value of ssthresh SHOULD be set
    /// arbitrarily high (e.g., to the size of the largest possible
    /// advertised window), but ssthresh MUST be reduced in response to
    /// congestion."
    public init(senderMaximumSegmentSize: Int) {
        self.senderMaximumSegmentSize = senderMaximumSegmentSize
        self.congestionWindow = Self.initialWindow(senderMaximumSegmentSize: senderMaximumSegmentSize)
        self.slowStartThreshold = .max
    }

    /// RFC 5681 §3.1's tiered initial window (IW), which "MUST be set using
    /// the following guidelines as an upper bound":
    ///   SMSS > 2190 bytes:            IW = 2*SMSS
    ///   1095 < SMSS <= 2190 bytes:    IW = 3*SMSS
    ///   SMSS <= 1095 bytes:           IW = 4*SMSS
    private static func initialWindow(senderMaximumSegmentSize smss: Int) -> Int {
        if smss > 2190 {
            return 2 * smss
        } else if smss > 1095 {
            return 3 * smss
        } else {
            return 4 * smss
        }
    }

    /// Advances the state machine on receipt of an ACK that acknowledges
    /// `bytesAcked` bytes of new data, per RFC 5681 §3.1.
    ///
    /// Resets the duplicate-ACK count, since acknowledging new data is by
    /// definition not a duplicate ACK. If fast recovery was active, this
    /// exits it by deflating `cwnd` to `ssthresh` per §3.2 step 6 ("When the
    /// next ACK arrives that acknowledges previously unacknowledged data, a
    /// TCP MUST set cwnd to ssthresh") — that same ACK does not also grow
    /// `cwnd` under the slow-start/congestion-avoidance rules below.
    public mutating func onAckReceived(bytesAcked: Int, senderMaximumSegmentSize: Int) {
        self.senderMaximumSegmentSize = senderMaximumSegmentSize
        duplicateAckCount = 0

        if isInFastRecovery {
            isInFastRecovery = false
            congestionWindow = slowStartThreshold
            return
        }

        if congestionWindow < slowStartThreshold {
            // §3.1 eq. (2): "cwnd += min(N, SMSS)" where N is the number of
            // previously unacknowledged bytes acked by this ACK (Appropriate
            // Byte Counting, RFC 3465) — caps slow start's growth at one
            // SMSS per ACK even if more bytes were acknowledged.
            congestionWindow += min(bytesAcked, senderMaximumSegmentSize)
        } else {
            // §3.1 eq. (3): "cwnd += SMSS*SMSS/cwnd", congestion avoidance's
            // per-ACK approximation of growing cwnd by one full-sized
            // segment per RTT. Per the RFC's implementation note directly
            // below eq. (3): "Since integer arithmetic is usually used ...
            // the formula ... can fail to increase cwnd when the congestion
            // window is larger than SMSS*SMSS. If the above formula yields
            // 0, the result SHOULD be rounded up to 1 byte."
            let increment = (senderMaximumSegmentSize * senderMaximumSegmentSize) / congestionWindow
            congestionWindow += max(increment, 1)
        }
    }

    /// Tracks a duplicate ACK. Returns `true` exactly once per loss episode
    /// — on the 3rd consecutive duplicate ACK — signaling the caller to
    /// retransmit the segment believed lost (RFC 5681 §3.2 steps 2-3: sets
    /// `ssthresh` per eq. (4) and inflates `cwnd` to `ssthresh + 3*SMSS`).
    ///
    /// - Parameter flightSize: `FlightSize` per RFC 5681 §3.2 step 2 (eq.
    ///   4) — the real number of bytes currently outstanding (sent but not
    ///   yet acknowledged), as tracked by the caller's own retransmission
    ///   queue. See the file-level `FlightSize` note.
    ///
    /// Further duplicate ACKs after the third return `false` and instead
    /// inflate `cwnd` by one SMSS each, per §3.2 step 4 ("For each
    /// additional duplicate ACK received (after the third), cwnd MUST be
    /// incremented by SMSS").
    @discardableResult
    public mutating func onDuplicateAck(flightSize: Int) -> Bool {
        duplicateAckCount += 1

        if isInFastRecovery {
            congestionWindow += senderMaximumSegmentSize
            return false
        }

        guard duplicateAckCount >= 3 else { return false }

        // §3.2 step 2 (eq. 4) and step 3.
        slowStartThreshold = Self.halvedSlowStartThreshold(
            flightSize: flightSize,
            senderMaximumSegmentSize: senderMaximumSegmentSize
        )
        congestionWindow = slowStartThreshold + 3 * senderMaximumSegmentSize
        isInFastRecovery = true
        return true
    }

    /// Responds to a retransmission-timeout-detected loss per RFC 5681
    /// §3.1: `ssthresh` is reduced per eq. (4) and `cwnd` collapses to
    /// exactly 1*SMSS (the "loss window," LW — "regardless of the value of
    /// IW"), returning the connection to slow start.
    ///
    /// - Parameter flightSize: `FlightSize` per RFC 5681 §3.1's eq. (4) —
    ///   see `onDuplicateAck(flightSize:)`'s parameter doc and the
    ///   file-level `FlightSize` note.
    public mutating func onRetransmissionTimeout(senderMaximumSegmentSize: Int, flightSize: Int) {
        self.senderMaximumSegmentSize = senderMaximumSegmentSize
        slowStartThreshold = Self.halvedSlowStartThreshold(
            flightSize: flightSize,
            senderMaximumSegmentSize: senderMaximumSegmentSize
        )
        congestionWindow = senderMaximumSegmentSize
        duplicateAckCount = 0
        isInFastRecovery = false
    }

    /// RFC 5681 eq. (4): `ssthresh = max(FlightSize/2, 2*SMSS)`.
    private static func halvedSlowStartThreshold(flightSize: Int, senderMaximumSegmentSize smss: Int) -> Int {
        max(flightSize / 2, 2 * smss)
    }

    #if DEBUG
    /// Test-only seam: jumps directly to a given `cwnd`/`ssthresh` pair so
    /// tests can set up a known congestion-avoidance (or any other) state
    /// without having to drive a full slow-start ramp-up first. This is not
    /// one of the state machine's real RFC-defined transitions — it exists
    /// purely for test setup, is compiled only into debug builds, and is
    /// not `public`, so it's reachable only via `@testable import` from
    /// this module's own test target.
    mutating func forceCongestionAvoidance(cwnd: Int, ssthresh: Int) {
        congestionWindow = cwnd
        slowStartThreshold = ssthresh
        duplicateAckCount = 0
        isInFastRecovery = false
    }
    #endif
}
