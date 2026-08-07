import Testing
@testable import WendyNetStack

@Suite struct `tcp retransmission timer` {
    @Test func `initializes RTO conservatively before any measurement`() {
        let timer = TCPRetransmissionTimer()
        #expect(timer.currentRTO >= .seconds(1))  // RFC 6298 §2.1: initial RTO = 1s
    }

    @Test func `first measurement sets SRTT and RTTVAR per RFC 6298 section 2_2`() {
        var timer = TCPRetransmissionTimer()
        timer.recordRoundTrip(.milliseconds(100))
        // SRTT := R, RTTVAR := R/2 per the RFC; RTO := SRTT + max(G, 4*RTTVAR).
        #expect(timer.currentRTO > .milliseconds(100))
    }

    @Test func `subsequent measurements smooth toward the new value`() {
        var timer = TCPRetransmissionTimer()
        timer.recordRoundTrip(.milliseconds(100))
        let firstRTO = timer.currentRTO
        timer.recordRoundTrip(.milliseconds(100))  // stable RTT
        // RTO should not grow when RTT is stable and repeated.
        #expect(timer.currentRTO <= firstRTO)
    }

    @Test func `backoff doubles the RTO and caps at 60 seconds`() {
        var timer = TCPRetransmissionTimer()
        timer.recordRoundTrip(.milliseconds(500))
        let before = timer.currentRTO
        timer.backoff()
        #expect(timer.currentRTO == before * 2)
        for _ in 0..<20 { timer.backoff() }
        #expect(timer.currentRTO <= .seconds(60))
    }

    @Test func `a successful measurement after backoff resets to the smoothed value`() {
        var timer = TCPRetransmissionTimer()
        timer.recordRoundTrip(.milliseconds(100))
        timer.backoff()
        timer.backoff()
        let backedOff = timer.currentRTO
        timer.recordRoundTrip(.milliseconds(100))
        #expect(timer.currentRTO < backedOff)
    }
}
