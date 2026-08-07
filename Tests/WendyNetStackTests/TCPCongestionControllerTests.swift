import Testing
@testable import WendyNetStack

@Suite struct `tcp congestion controller` {
    private let smss = 1460

    @Test func `starts in slow start with a conservative initial window`() {
        let controller = TCPCongestionController(senderMaximumSegmentSize: smss)
        #expect(controller.congestionWindow <= 4 * smss)  // RFC 5681 §3.1's IW bound
    }

    @Test func `slow start grows cwnd by one SMSS per ACKed segment`() {
        var controller = TCPCongestionController(senderMaximumSegmentSize: smss)
        let before = controller.congestionWindow
        controller.onAckReceived(bytesAcked: smss, senderMaximumSegmentSize: smss)
        #expect(controller.congestionWindow == before + smss)
    }

    @Test func `congestion avoidance grows cwnd roughly linearly once past ssthresh`() {
        var controller = TCPCongestionController(senderMaximumSegmentSize: smss)
        controller.forceCongestionAvoidance(cwnd: 10 * smss, ssthresh: 10 * smss)  // test seam
        let before = controller.congestionWindow
        for _ in 0..<10 { controller.onAckReceived(bytesAcked: smss, senderMaximumSegmentSize: smss) }
        // Roughly one SMSS growth per RTT-worth of ACKs (10 segments), not one SMSS per ACK.
        #expect(controller.congestionWindow < before + 10 * smss)
        #expect(controller.congestionWindow > before)
    }

    @Test func `third duplicate ack triggers fast retransmit and halves cwnd`() {
        var controller = TCPCongestionController(senderMaximumSegmentSize: smss)
        controller.forceCongestionAvoidance(cwnd: 20 * smss, ssthresh: 10 * smss)
        controller.onDuplicateAck()
        controller.onDuplicateAck()
        let triggered = controller.onDuplicateAck()
        #expect(triggered == true)  // signals the caller to retransmit the missing segment
        #expect(controller.congestionWindow < 20 * smss)
    }

    @Test func `retransmission timeout resets to slow start with halved ssthresh`() {
        var controller = TCPCongestionController(senderMaximumSegmentSize: smss)
        controller.forceCongestionAvoidance(cwnd: 20 * smss, ssthresh: 10 * smss)
        controller.onRetransmissionTimeout(senderMaximumSegmentSize: smss)
        #expect(controller.congestionWindow == smss)
        #expect(controller.slowStartThreshold <= 10 * smss)
    }
}
