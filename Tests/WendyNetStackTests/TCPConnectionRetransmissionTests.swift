import Testing
@testable import WendyNetStack

@Suite struct `tcp connection retransmission` {
    @Test func `retransmits a segment once its RTO deadline has elapsed, but not before`() async {
        let connection = try! await establishedConnection(senderMaximumSegmentSize: 10)
        let written = await connection.write(Array(0..<10).map { UInt8($0) })
        #expect(written.count == 1)
        #expect(written[0].header.sequenceNumber == TCPSequenceNumber(1001))

        // RFC 6298 §2.1: before any RTT measurement, RTO is 1 second.
        let tooSoon = await connection.advanceTime(by: .milliseconds(500))
        #expect(tooSoon.isEmpty)

        // Cumulative 1.1s: past the 1s RTO, with no ACK ever having arrived.
        let expired = await connection.advanceTime(by: .milliseconds(600))
        #expect(expired.count == 1)
        #expect(expired[0].header.sequenceNumber == TCPSequenceNumber(1001))
        #expect(expired[0].payload == Array(0..<10).map { UInt8($0) })
    }

    @Test func `three duplicate acks trigger immediate retransmission without waiting for the RTO`() async {
        let connection = try! await establishedConnection(senderMaximumSegmentSize: 10)
        let written = await connection.write(Array(0..<10).map { UInt8($0) })
        #expect(written.count == 1)

        var dupAck = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1001))
        dupAck.flags = [.ack]
        dupAck.window = 65535

        _ = await connection.receive(dupAck, payload: [])
        _ = await connection.receive(dupAck, payload: [])
        _ = await connection.receive(dupAck, payload: [])  // the 3rd duplicate ACK

        // No time has advanced at all -- this must be the fast-retransmit
        // path (RFC 5681 §3.2), not the RTO path.
        let retransmitted = await connection.drainPendingOutbound()
        #expect(retransmitted.count == 1)
        #expect(retransmitted[0].header.sequenceNumber == TCPSequenceNumber(1001))
        #expect(retransmitted[0].payload == Array(0..<10).map { UInt8($0) })
    }

    @Test func `SACK blocks cause only the genuinely-missing range to be retransmitted, not the whole window`() async {
        let connection = try! await establishedConnection(senderMaximumSegmentSize: 10)
        // Three 10-byte segments: [1001,1011), [1011,1021), [1021,1031).
        let written = await connection.write(Array(0..<30).map { UInt8($0) })
        #expect(written.count == 3)

        // Peer received segment 1 in order -> cumulative ACK to 1011.
        var cumulativeAck = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1011))
        cumulativeAck.flags = [.ack]
        cumulativeAck.window = 65535
        _ = await connection.receive(cumulativeAck, payload: [])
        #expect(await connection.drainPendingOutbound().isEmpty)

        // Segment 2 [1011,1021) is lost; segment 3 [1021,1031) arrived out
        // of order. The peer reports that via SACK on 3 duplicate ACKs.
        var dupAck = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1011))
        dupAck.flags = [.ack]
        dupAck.window = 65535
        dupAck.options.selectiveAcks = [(TCPSequenceNumber(1021), TCPSequenceNumber(1031))]

        _ = await connection.receive(dupAck, payload: [])
        _ = await connection.receive(dupAck, payload: [])
        _ = await connection.receive(dupAck, payload: [])

        let retransmitted = await connection.drainPendingOutbound()
        // Only the genuinely-missing segment 2 is resent -- not segment 3
        // (already SACKed) and not "the whole window" (both outstanding segments).
        #expect(retransmitted.count == 1)
        #expect(retransmitted[0].header.sequenceNumber == TCPSequenceNumber(1011))
        #expect(retransmitted[0].payload == Array(10..<20).map { UInt8($0) })
    }

    @Test func `write never sends more unacknowledged bytes than min(receiverWindow, congestionWindow) allows`() async {
        // SMSS=100 keeps cwnd's initial window (4*SMSS=400) well above the
        // receiver window below, so the receiver window is the binding
        // constraint being tested, not congestion control.
        let connection = try! await establishedConnection(senderMaximumSegmentSize: 100)

        var windowUpdate = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1001))
        windowUpdate.flags = [.ack]
        windowUpdate.window = 25
        _ = await connection.receive(windowUpdate, payload: [])

        let sent = await connection.write(Array(repeating: 0xFF, count: 100))
        let totalBytesSent = sent.reduce(0) { $0 + $1.payload.count }
        #expect(totalBytesSent == 25)  // capped by the 25-byte receiver window, not the 100 requested
    }

    @Test func `generates SACK blocks in the ack when out-of-order data is buffered`() async {
        let connection = try! await establishedConnection()

        var outOfOrder = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(510), acknowledgmentNumber: .init(1001))
        outOfOrder.flags = [.ack]
        let response = await connection.receive(outOfOrder, payload: [0xAA, 0xBB])

        #expect(response.count == 1)
        let sacks = response[0].options.selectiveAcks
        #expect(sacks.count == 1)
        #expect(sacks[0].0 == TCPSequenceNumber(510))
        #expect(sacks[0].1 == TCPSequenceNumber(512))
    }

    @Test func `drops an ack acknowledging bytes never sent instead of corrupting send state`() async {
        // RFC 793 §3.9: "If the ACK acks something not yet sent (SEG.ACK >
        // SND.NXT) then send an ACK, drop the segment, and return." Added
        // during self-review -- not in the brief's required test list, but
        // this exact boundary (an ack number beyond SND.NXT) is easy to get
        // wrong in a way none of the other tests would catch: it would
        // otherwise incorrectly drain still-outstanding segments out of the
        // retransmission queue and advance SND.UNA past SND.NXT.
        let connection = try! await establishedConnection(senderMaximumSegmentSize: 10)
        let written = await connection.write(Array(0..<10).map { UInt8($0) })  // seq [1001,1011)
        #expect(written.count == 1)

        var bogusAck = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(50_000))
        bogusAck.flags = [.ack]
        bogusAck.window = 65535
        _ = await connection.receive(bogusAck, payload: [])
        #expect(await connection.drainPendingOutbound().isEmpty)

        // The genuinely-outstanding segment is still tracked and still
        // retransmitted normally once its real RTO elapses.
        let expired = await connection.advanceTime(by: .seconds(2))
        #expect(expired.count == 1)
        #expect(expired[0].header.sequenceNumber == TCPSequenceNumber(1001))
    }

    @Test func `does not sample RTT from a retransmitted segment, per Karn's algorithm`() async {
        let connection = try! await establishedConnection(senderMaximumSegmentSize: 10)
        _ = await connection.write(Array(0..<10).map { UInt8($0) })  // seq [1001,1011)

        // Force a timeout + retransmission, which doubles the RTO.
        let retransmitted = await connection.advanceTime(by: .seconds(2))
        #expect(retransmitted.count == 1)
        let backedOffRTO = await connection.debugCurrentRTO
        #expect(backedOffRTO > .seconds(1))  // RFC 6298 §5.5: doubled from the 1s initial RTO

        // Immediately (no further time elapsed) ACK the retransmitted
        // segment. If Karn's algorithm were violated, this near-zero
        // elapsed time would be sampled as the RTT, changing RTO away from
        // the backed-off value instead of leaving it untouched.
        var ack = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1011))
        ack.flags = [.ack]
        ack.window = 65535
        _ = await connection.receive(ack, payload: [])

        let afterAckRTO = await connection.debugCurrentRTO
        #expect(afterAckRTO == backedOffRTO)  // unchanged: no RTT sample was taken from the retransmitted segment
    }
}

/// Drives a `TCPConnection` through a full handshake for tests that need an
/// established connection as their starting point.
private func establishedConnection(senderMaximumSegmentSize: Int = 536) async throws -> TCPConnection {
    let connection = TCPConnection(localISS: .init(1000), senderMaximumSegmentSize: senderMaximumSegmentSize)
    var syn = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(500), acknowledgmentNumber: .init(0))
    syn.flags = [.syn]
    _ = await connection.receive(syn, payload: [])
    var ack = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1001))
    ack.flags = [.ack]
    _ = await connection.receive(ack, payload: [])
    return connection
}
