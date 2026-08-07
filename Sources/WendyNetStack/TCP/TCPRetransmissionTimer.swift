/// Tracks the retransmission timeout (RTO) for a TCP connection using the
/// RFC 6298 smoothed round-trip time (SRTT) estimator.
///
/// This type is pure logic with no dependency on real time or networking:
/// the caller supplies each measured round-trip duration directly via
/// `recordRoundTrip(_:)`, which makes it fast and deterministic to test.
/// Nothing here schedules an actual timer — that responsibility belongs to
/// the caller (e.g. `TCPConnection`), which is expected to use `currentRTO`
/// as the duration to wait before treating a segment as lost.
public struct TCPRetransmissionTimer: Sendable {
    /// RFC 6298 §2.1: until the first RTT measurement is made, RTO must be
    /// set to 1 second.
    private static let initialRTO: Duration = .seconds(1)

    /// RFC 6298 §2.4: clock granularity `G`. RFC 6298 assumes this is the
    /// tick size of a real OS timer; since this type isn't driven by one, a
    /// small fixed constant stands in for it.
    private static let clockGranularity: Duration = .milliseconds(100)

    /// RFC 6298 §2.5: a maximum value MAY be placed on RTO, but it must be
    /// at least 60 seconds. We use exactly that floor as our cap.
    private static let maximumRTO: Duration = .seconds(60)

    /// α = 1/8, the SRTT smoothing factor from RFC 6298 §2.
    private static let alpha: Double = 0.125

    /// β = 1/4, the RTTVAR smoothing factor from RFC 6298 §2.
    private static let beta: Double = 0.25

    /// K = 4, the RTTVAR multiplier used when computing RTO from SRTT and
    /// RTTVAR (RFC 6298 §2.2, §2.3).
    private static let k: Double = 4

    /// Smoothed round-trip time estimate. `nil` until the first measurement
    /// is recorded (RFC 6298 §2.1's "until a round-trip time (RTT) measurement
    /// has been made" case).
    private var smoothedRoundTripTime: Duration?

    /// Round-trip time variation estimate. `nil` alongside `smoothedRoundTripTime`.
    private var roundTripTimeVariation: Duration?

    /// The current retransmission timeout, kept up to date by
    /// `recordRoundTrip(_:)` and `backoff()`.
    public private(set) var currentRTO: Duration

    public init() {
        self.currentRTO = Self.initialRTO
    }

    /// Records a freshly measured round-trip time `R` and updates SRTT,
    /// RTTVAR, and RTO per RFC 6298 §2.2 (first measurement) or §2.3
    /// (subsequent measurements).
    ///
    /// Reset-after-backoff interpretation: RFC 6298 doesn't explicitly say
    /// what happens to a timer that has been exponentially backed off
    /// (§5.5) once a *new, unambiguous* RTT sample arrives. Per Karn's
    /// algorithm (§2's discussion of not using retransmitted segments'
    /// timing), an RTT sample that this method receives is assumed to
    /// already be unambiguous — that filtering is the caller's
    /// responsibility, not this type's. Given a clean sample, we treat it
    /// exactly like any other measurement: SRTT/RTTVAR are updated from it
    /// and RTO is recomputed from the result, discarding whatever the
    /// backoff had inflated RTO to. This matches the RFC's general model
    /// that RTO is *always* derived from SRTT/RTTVAR/G, never carried over
    /// as independent state — backoff is the one exception, and only until
    /// the next real measurement supersedes it.
    public mutating func recordRoundTrip(_ measured: Duration) {
        guard let srtt = smoothedRoundTripTime, let rttvar = roundTripTimeVariation else {
            // RFC 6298 §2.2: first measurement.
            smoothedRoundTripTime = measured
            roundTripTimeVariation = measured / 2
            recomputeRTO()
            return
        }

        // RFC 6298 §2.3: subsequent measurements. RTTVAR is updated from the
        // *previous* SRTT before SRTT itself is updated.
        let delta = absoluteDifference(srtt, measured)
        let newRTTVAR = (roundTripTimeVariation ?? rttvar) * (1 - Self.beta) + delta * Self.beta
        let newSRTT = srtt * (1 - Self.alpha) + measured * Self.alpha
        roundTripTimeVariation = newRTTVAR
        smoothedRoundTripTime = newSRTT
        recomputeRTO()
    }

    /// Doubles the current RTO in response to a retransmission timeout, per
    /// RFC 6298 §5.5's "Karn's algorithm" backoff, capped at `maximumRTO`
    /// per §2.5.
    public mutating func backoff() {
        currentRTO = min(currentRTO * 2, Self.maximumRTO)
    }

    /// RFC 6298 §2.2/§2.3: RTO := SRTT + max(G, K*RTTVAR).
    ///
    /// §2.4 additionally requires: "Whenever RTO is computed, if it is less
    /// than 1 second, then the RTO SHOULD be rounded up to 1 second." That
    /// floor applies to every computed RTO, not just the pre-measurement
    /// initial value from §2.1, so it's enforced here rather than only in
    /// `init()`.
    private mutating func recomputeRTO() {
        guard let srtt = smoothedRoundTripTime, let rttvar = roundTripTimeVariation else {
            currentRTO = Self.initialRTO
            return
        }
        let variationTerm = max(Self.clockGranularity, rttvar * Self.k)
        currentRTO = max(srtt + variationTerm, Self.initialRTO)
    }

    /// `|SRTT - R|` per RFC 6298 §2.3, computed without relying on `Duration`
    /// having a signed-magnitude subtraction operator.
    private func absoluteDifference(_ lhs: Duration, _ rhs: Duration) -> Duration {
        lhs > rhs ? lhs - rhs : rhs - lhs
    }
}

extension Duration {
    /// Divides a duration by an integer divisor, used for RFC 6298 §2.2's
    /// `RTTVAR := R/2` initialization.
    fileprivate static func / (lhs: Duration, rhs: Int) -> Duration {
        lhs / Double(rhs)
    }
}
