import Testing
@testable import WendyNetStack

@Suite struct `tcp connection retransmission` {
    @Test func `retransmits a segment once its RTO deadline has elapsed, but not before`() async throws {
        let connection = try await establishedConnection(senderMaximumSegmentSize: 10)
        let written = await outboundSegments(from: connection) {
            await connection.write(Array(0..<10).map { UInt8($0) })
        }
        #expect(written.count == 1)
        #expect(written[0].header.sequenceNumber == TCPSequenceNumber(1001))

        // RFC 6298 §2.1: before any RTT measurement, RTO is 1 second.
        let tooSoon = await outboundSegments(from: connection) {
            await connection.advanceTime(by: .milliseconds(500))
        }
        #expect(tooSoon.isEmpty)

        // Cumulative 1.1s: past the 1s RTO, with no ACK ever having arrived.
        let expired = await outboundSegments(from: connection) {
            await connection.advanceTime(by: .milliseconds(600))
        }
        #expect(expired.count == 1)
        #expect(expired[0].header.sequenceNumber == TCPSequenceNumber(1001))
        #expect(expired[0].payload == Array(0..<10).map { UInt8($0) })
    }

    @Test func `three duplicate acks trigger immediate retransmission without waiting for the RTO`() async throws {
        let connection = try await establishedConnection(senderMaximumSegmentSize: 10)
        let written = await outboundSegments(from: connection) {
            await connection.write(Array(0..<10).map { UInt8($0) })
        }
        #expect(written.count == 1)

        var dupAck = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1001))
        dupAck.flags = [.ack]
        dupAck.window = 65535

        // No time advances at all across the three -- whatever comes back
        // must be the fast-retransmit path (RFC 5681 §3.2), not the RTO path.
        // Only the 3rd duplicate may produce anything.
        let onFirstDuplicate = await outboundSegments(from: connection) {
            await connection.receive(dupAck, payload: [])
        }
        #expect(onFirstDuplicate.isEmpty)
        let onSecondDuplicate = await outboundSegments(from: connection) {
            await connection.receive(dupAck, payload: [])
        }
        #expect(onSecondDuplicate.isEmpty)
        let retransmitted = await outboundSegments(from: connection) {
            await connection.receive(dupAck, payload: [])  // the 3rd duplicate ACK
        }

        #expect(retransmitted.count == 1)
        #expect(retransmitted[0].header.sequenceNumber == TCPSequenceNumber(1001))
        #expect(retransmitted[0].payload == Array(0..<10).map { UInt8($0) })
    }

    @Test func `SACK blocks cause only the genuinely-missing range to be retransmitted, not the whole window`() async throws {
        let connection = try await establishedConnection(senderMaximumSegmentSize: 10)
        // Three 10-byte segments: [1001,1011), [1011,1021), [1021,1031).
        let written = await outboundSegments(from: connection) {
            await connection.write(Array(0..<30).map { UInt8($0) })
        }
        #expect(written.count == 3)

        // Peer received segment 1 in order -> cumulative ACK to 1011.
        var cumulativeAck = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1011))
        cumulativeAck.flags = [.ack]
        cumulativeAck.window = 65535
        // A plain cumulative ACK with nothing left buffered to flush must
        // produce no outbound segment at all.
        let onCumulativeAck = await outboundSegments(from: connection) {
            await connection.receive(cumulativeAck, payload: [])
        }
        #expect(onCumulativeAck.isEmpty)

        // Segment 2 [1011,1021) is lost; segment 3 [1021,1031) arrived out
        // of order. The peer reports that via SACK on 3 duplicate ACKs.
        var dupAck = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1011))
        dupAck.flags = [.ack]
        dupAck.window = 65535
        dupAck.options.selectiveAcks = [(TCPSequenceNumber(1021), TCPSequenceNumber(1031))]

        await outboundSegments(from: connection) {
            await connection.receive(dupAck, payload: [])
        }
        await outboundSegments(from: connection) {
            await connection.receive(dupAck, payload: [])
        }
        let retransmitted = await outboundSegments(from: connection) {
            await connection.receive(dupAck, payload: [])
        }

        // Only the genuinely-missing segment 2 is resent -- not segment 3
        // (already SACKed) and not "the whole window" (both outstanding segments).
        #expect(retransmitted.count == 1)
        #expect(retransmitted[0].header.sequenceNumber == TCPSequenceNumber(1011))
        #expect(retransmitted[0].payload == Array(10..<20).map { UInt8($0) })
    }

    @Test func `write never sends more unacknowledged bytes than min(receiverWindow, congestionWindow) allows`() async throws {
        // SMSS=100 keeps cwnd's initial window (4*SMSS=400) well above the
        // receiver window below, so the receiver window is the binding
        // constraint being tested, not congestion control.
        let connection = try await establishedConnection(senderMaximumSegmentSize: 100)

        var windowUpdate = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1001))
        windowUpdate.flags = [.ack]
        windowUpdate.window = 25
        await outboundSegments(from: connection) {
            await connection.receive(windowUpdate, payload: [])
        }

        let sent = await outboundSegments(from: connection) {
            await connection.write(Array(repeating: 0xFF, count: 100))
        }
        let totalBytesSent = sent.reduce(0) { $0 + $1.payload.count }
        #expect(totalBytesSent == 25)  // capped by the 25-byte receiver window, not the 100 requested
    }

    @Test func `generates SACK blocks in the ack when out-of-order data is buffered`() async throws {
        let connection = try await establishedConnection()

        var outOfOrder = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(510), acknowledgmentNumber: .init(1001))
        outOfOrder.flags = [.ack]
        let response = await outboundSegments(from: connection) {
            await connection.receive(outOfOrder, payload: [0xAA, 0xBB])
        }

        #expect(response.count == 1)
        let sacks = response[0].header.options.selectiveAcks
        #expect(sacks.count == 1)
        #expect(sacks[0].0 == TCPSequenceNumber(510))
        #expect(sacks[0].1 == TCPSequenceNumber(512))
    }

    @Test func `drops an ack acknowledging bytes never sent instead of corrupting send state`() async throws {
        // RFC 793 §3.9: "If the ACK acks something not yet sent (SEG.ACK >
        // SND.NXT) then send an ACK, drop the segment, and return." Added
        // during self-review -- not in the brief's required test list, but
        // this exact boundary (an ack number beyond SND.NXT) is easy to get
        // wrong in a way none of the other tests would catch: it would
        // otherwise incorrectly drain still-outstanding segments out of the
        // retransmission queue and advance SND.UNA past SND.NXT.
        let connection = try await establishedConnection(senderMaximumSegmentSize: 10)
        let written = await outboundSegments(from: connection) {
            await connection.write(Array(0..<10).map { UInt8($0) })  // seq [1001,1011)
        }
        #expect(written.count == 1)

        var bogusAck = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(50_000))
        bogusAck.flags = [.ack]
        bogusAck.window = 65535
        let onBogusAck = await outboundSegments(from: connection) {
            await connection.receive(bogusAck, payload: [])
        }
        #expect(onBogusAck.isEmpty)  // dropped, nothing sent

        // The genuinely-outstanding segment is still tracked and still
        // retransmitted normally once its real RTO elapses.
        let expired = await outboundSegments(from: connection) {
            await connection.advanceTime(by: .seconds(2))
        }
        #expect(expired.count == 1)
        #expect(expired[0].header.sequenceNumber == TCPSequenceNumber(1001))
    }

    @Test func `does not sample RTT from a retransmitted segment, per Karn's algorithm`() async throws {
        let connection = try await establishedConnection(senderMaximumSegmentSize: 10)
        await outboundSegments(from: connection) {
            await connection.write(Array(0..<10).map { UInt8($0) })  // seq [1001,1011)
        }

        // Force a timeout + retransmission, which doubles the RTO.
        let retransmitted = await outboundSegments(from: connection) {
            await connection.advanceTime(by: .seconds(2))
        }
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
        await outboundSegments(from: connection) {
            await connection.receive(ack, payload: [])
        }

        let afterAckRTO = await connection.debugCurrentRTO
        #expect(afterAckRTO == backedOffRTO)  // unchanged: no RTT sample was taken from the retransmitted segment
    }

    @Test func `a reordered segment with a smaller window does not shrink receiverWindow below a fresher update`() async throws {
        // SMSS=100 keeps cwnd's initial window (4*SMSS=400) above every
        // receiverWindow value used below, so receiverWindow stays the
        // binding constraint on write() throughout this test.
        let connection = try await establishedConnection(senderMaximumSegmentSize: 100)

        // A fresh window update: SEG.SEQ=700 is greater than the connection's
        // baseline SND.WL1 (the peer's ISN, 500 -- see `establishedConnection`),
        // so RFC 793 §3.9's freshness rule accepts it.
        var freshUpdate = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(700), acknowledgmentNumber: .init(1001))
        freshUpdate.flags = [.ack]
        freshUpdate.window = 300
        await outboundSegments(from: connection) {
            await connection.receive(freshUpdate, payload: [])
        }

        // A reordered/delayed segment now arrives carrying an OLDER sequence
        // number (600 < 700) and a much smaller window (10). Per RFC 793
        // §3.9's window-update rule, SND.WL1 (700, set above) is fresher than
        // this segment's SEG.SEQ (600), so this must NOT update
        // receiverWindow.
        var reordered = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(600), acknowledgmentNumber: .init(1001))
        reordered.flags = [.ack]
        reordered.window = 10
        await outboundSegments(from: connection) {
            await connection.receive(reordered, payload: [])
        }

        let sent = await outboundSegments(from: connection) {
            await connection.write(Array(repeating: 0xFF, count: 300))
        }
        let totalBytesSent = sent.reduce(0) { $0 + $1.payload.count }
        // If the stale/reordered segment had been allowed to clobber
        // receiverWindow, this would be capped at 10 instead of 300.
        #expect(totalBytesSent == 300)
    }

    @Test func `ignores a SACK block whose right edge exceeds SND.NXT and still retransmits the falsely-covered range`() async throws {
        let connection = try await establishedConnection(senderMaximumSegmentSize: 10)
        // Two 10-byte segments: [1001,1011), [1011,1021). SND.NXT is now 1021.
        let written = await outboundSegments(from: connection) {
            await connection.write(Array(0..<20).map { UInt8($0) })
        }
        #expect(written.count == 2)

        // The peer's cumulative ACK never advances past 1001 (both segments
        // remain outstanding), and it reports a SACK block claiming to cover
        // [1011, 5000) -- a right edge far beyond SND.NXT (1021), which no
        // legitimate peer could ever report since this side has never sent
        // anything past sequence number 1021.
        var dupAck = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1001))
        dupAck.flags = [.ack]
        dupAck.window = 65535
        dupAck.options.selectiveAcks = [(TCPSequenceNumber(1011), TCPSequenceNumber(5000))]

        await outboundSegments(from: connection) {
            await connection.receive(dupAck, payload: [])
        }
        await outboundSegments(from: connection) {
            await connection.receive(dupAck, payload: [])
        }
        let retransmitted = await outboundSegments(from: connection) {
            await connection.receive(dupAck, payload: [])  // the 3rd duplicate ACK
        }

        // If the malformed SACK block were trusted, segment 2 [1011,1021)
        // would be (wrongly) treated as covered and skipped -- only segment 1
        // would come back. With the fix, the block is discarded entirely
        // (its right edge exceeds SND.NXT), so both genuinely-outstanding
        // segments are retransmitted.
        #expect(retransmitted.count == 2)
        let sequenceNumbers = retransmitted.map { $0.header.sequenceNumber }
        #expect(sequenceNumbers.contains(TCPSequenceNumber(1001)))
        #expect(sequenceNumbers.contains(TCPSequenceNumber(1011)))
        let secondSegment = retransmitted.first { $0.header.sequenceNumber == TCPSequenceNumber(1011) }
        #expect(secondSegment?.payload == Array(10..<20).map { UInt8($0) })
    }

    @Test func `an out-of-range ack does not poison window-update state, and a later legitimate update still applies`() async throws {
        // SMSS=100 keeps cwnd (initial 4*SMSS=400) comfortably above every
        // receiverWindow value used below, so receiverWindow -- not cwnd --
        // is what's actually being exercised throughout.
        let connection = try await establishedConnection(senderMaximumSegmentSize: 100)

        // A malformed/adversarial ACK: SEG.ACK (999999) is nowhere near
        // SND.NXT (1001, nothing sent yet). If the freshness check ran before
        // validating that SEG.ACK is actually in range, this segment's SEG.SEQ
        // would satisfy the freshness check against the connection's SND.WL1
        // baseline (501, the final handshake ACK's SEG.SEQ), permanently
        // "poisoning" SND.WL1/SND.WL2 -- no future legitimate segment's real,
        // much smaller, gradually-advancing SEG.SEQ could ever win the
        // freshness check again.
        //
        // SEG.SEQ is deliberately 1500, not something wild: RCV.NXT is 501 and
        // RCV.WND is 65535, so 1500 sits inside the acceptable receive window
        // and therefore survives RFC 793 §3.9's *sequence* check -- while
        // still being ahead of SND.WL1, which is what makes it a poisoning
        // candidate. That is essential to this test's purpose. An
        // out-of-window SEG.SEQ would be rejected by the acceptability check
        // in `receive(_:payload:)` and never reach the SEG.ACK range guard
        // being tested here at all, so the test would keep passing while
        // exercising nothing.
        var malformed = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(1500), acknowledgmentNumber: .init(999_999))
        malformed.flags = [.ack]
        malformed.window = 1
        let malformedResponse = await outboundSegments(from: connection) {
            await connection.receive(malformed, payload: [])
        }
        // Proof it got past the acceptability gate: an *unacceptable* segment
        // is answered with a bare ACK at RCV.NXT (see
        // `TCPSegmentAcceptabilityTests`), whereas an acceptable, payload-free
        // one draws no reply. Empty means this segment really did reach
        // `processInboundAcknowledgment`'s `SEG.ACK <= SND.NXT` guard.
        #expect(malformedResponse.isEmpty)

        // The malformed segment's tiny window (1) must not have taken
        // effect at all: a moderate write right after should still go out
        // in full, not get capped to 1.
        let firstWrite = await outboundSegments(from: connection) {
            await connection.write(Array(repeating: 0xFF, count: 50))
        }
        let firstWriteBytes = firstWrite.reduce(0) { $0 + $1.payload.count }
        #expect(firstWriteBytes == 50)

        // A genuinely fresh, legitimate window update now arrives (SEG.SEQ
        // = 700, in range, and comfortably greater than the connection's
        // real SND.WL1 baseline of 501). If the malformed segment above had
        // poisoned SND.WL1 to 1500, this would fail the freshness check
        // and receiverWindow would stay wrong forever.
        var freshUpdate = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(700), acknowledgmentNumber: .init(1001))
        freshUpdate.flags = [.ack]
        freshUpdate.window = 300
        await outboundSegments(from: connection) {
            await connection.receive(freshUpdate, payload: [])
        }

        // 50 bytes are already in flight from `firstWrite`, so of a large
        // write request, only 300 - 50 = 250 more bytes should fit under
        // the newly-applied 300-byte window.
        let secondWrite = await outboundSegments(from: connection) {
            await connection.write(Array(repeating: 0xFF, count: 1000))
        }
        let secondWriteBytes = secondWrite.reduce(0) { $0 + $1.payload.count }
        #expect(secondWriteBytes == 250)
    }
}

/// Drives a `TCPConnection` through a full handshake for tests that need an
/// established connection as their starting point, consuming everything that
/// handshake puts on `outboundPackets` so each test starts with an empty
/// stream.
private func establishedConnection(senderMaximumSegmentSize: Int = 536) async throws -> TCPConnection {
    let connection = TCPConnection(localISS: .init(1000), senderMaximumSegmentSize: senderMaximumSegmentSize)
    var syn = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(500), acknowledgmentNumber: .init(0))
    syn.flags = [.syn]
    await outboundSegments(from: connection) {
        await connection.receive(syn, payload: [])
    }
    var ack = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1001))
    ack.flags = [.ack]
    // A real peer always advertises a receive window in its final
    // handshake ACK; this connection now records it (RFC 793 §3.9's
    // SYN-RECEIVED rule) instead of assuming UInt16.max.
    ack.window = 65535
    await outboundSegments(from: connection) {
        await connection.receive(ack, payload: [])
    }
    return connection
}
