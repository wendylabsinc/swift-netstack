import Testing
@testable import WendyNetStack

@Suite struct `tcp connection window scaling and timestamps` {
    @Test func `window scale negotiated when both sides offer it multiplies the effective receive window`() async throws {
        let connection = TCPConnection(localISS: .init(1000), localWindowScaleShift: 2)

        var syn = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(500), acknowledgmentNumber: .init(0))
        syn.flags = [.syn]
        syn.options.windowScale = 3  // peer offers shift 3
        let synAckResponse = await connection.receive(syn, payload: [])
        #expect(synAckResponse.count == 1)
        // Our own offered shift is echoed in the SYN-ACK -- not the peer's.
        #expect(synAckResponse[0].options.windowScale == 2)

        var ack = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1001))
        ack.flags = [.ack]
        _ = await connection.receive(ack, payload: [])

        // Peer advertises a raw wire window of 100. Since both sides
        // offered window scaling, the negotiated shift (the peer's offered
        // 3) means the *effective* window is 100 << 3 = 800 -- without the
        // wire `TCPHeader.window` field itself ever being mutated anywhere.
        var windowUpdate = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(600), acknowledgmentNumber: .init(1001))
        windowUpdate.flags = [.ack]
        windowUpdate.window = 100
        _ = await connection.receive(windowUpdate, payload: [])

        #expect(await connection.debugEffectiveReceiverWindow == 800)
    }

    @Test func `window scale offered only by the peer -- not by the local side -- is not negotiated`() async throws {
        let connection = TCPConnection(localISS: .init(1000), localWindowScaleShift: nil)

        var syn = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(500), acknowledgmentNumber: .init(0))
        syn.flags = [.syn]
        syn.options.windowScale = 5  // the peer offers, we don't
        let synAckResponse = await connection.receive(syn, payload: [])
        #expect(synAckResponse[0].options.windowScale == nil)

        var ack = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1001))
        ack.flags = [.ack]
        _ = await connection.receive(ack, payload: [])

        var windowUpdate = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(600), acknowledgmentNumber: .init(1001))
        windowUpdate.flags = [.ack]
        windowUpdate.window = 100
        _ = await connection.receive(windowUpdate, payload: [])

        // Unscaled: negotiation requires *both* sides to have offered it.
        #expect(await connection.debugEffectiveReceiverWindow == 100)
    }

    @Test func `window scale offered only by the local side -- not by the peer -- is not negotiated`() async throws {
        let connection = TCPConnection(localISS: .init(1000), localWindowScaleShift: 4)

        var syn = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(500), acknowledgmentNumber: .init(0))
        syn.flags = [.syn]  // no windowScale option from the peer
        let synAckResponse = await connection.receive(syn, payload: [])
        // Even though we're configured to offer it, we withhold it here
        // since the peer's SYN never offered it either.
        #expect(synAckResponse[0].options.windowScale == nil)

        var ack = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1001))
        ack.flags = [.ack]
        _ = await connection.receive(ack, payload: [])

        var windowUpdate = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(600), acknowledgmentNumber: .init(1001))
        windowUpdate.flags = [.ack]
        windowUpdate.window = 100
        _ = await connection.receive(windowUpdate, payload: [])

        #expect(await connection.debugEffectiveReceiverWindow == 100)
    }

    @Test func `timestamp option, once negotiated, is echoed on every subsequent segment with a monotonic value`() async throws {
        let connection = TCPConnection(localISS: .init(1000), offersTimestamps: true)

        var syn = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(500), acknowledgmentNumber: .init(0))
        syn.flags = [.syn]
        syn.options.timestamp = (value: 5000, echoReply: 0)
        let synAckResponse = await connection.receive(syn, payload: [])
        #expect(synAckResponse[0].options.timestamp?.echoReply == 5000)

        var ack = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1001))
        ack.flags = [.ack]
        ack.options.timestamp = (value: 5001, echoReply: synAckResponse[0].options.timestamp?.value ?? 0)
        _ = await connection.receive(ack, payload: [])

        var data1 = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1001))
        data1.flags = [.ack]
        data1.options.timestamp = (value: 5002, echoReply: 0)
        let response1 = await connection.receive(data1, payload: [0x01])
        #expect(response1[0].options.timestamp?.echoReply == 5002)
        let firstValue = response1[0].options.timestamp?.value

        var data2 = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(502), acknowledgmentNumber: .init(1001))
        data2.flags = [.ack]
        data2.options.timestamp = (value: 5003, echoReply: 0)
        let response2 = await connection.receive(data2, payload: [0x02])
        #expect(response2[0].options.timestamp?.echoReply == 5003)
        let secondValue = response2[0].options.timestamp?.value

        #expect(firstValue != nil && secondValue != nil)
        #expect(secondValue! >= firstValue!)  // monotonically non-decreasing
    }

    @Test func `timestamp is never attached once negotiation fails because the peer's SYN did not offer it`() async throws {
        let connection = TCPConnection(localISS: .init(1000), offersTimestamps: true)

        var syn = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(500), acknowledgmentNumber: .init(0))
        syn.flags = [.syn]  // no timestamp option from the peer
        let synAckResponse = await connection.receive(syn, payload: [])
        #expect(synAckResponse[0].options.timestamp == nil)

        var ack = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1001))
        ack.flags = [.ack]
        _ = await connection.receive(ack, payload: [])

        var data = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1001))
        data.flags = [.ack]
        let response = await connection.receive(data, payload: [0x01])
        #expect(response[0].options.timestamp == nil)
    }
}

@Suite struct `tcp connection close sequence` {
    @Test func `passive close: peer FIN moves to close-wait, then local close() completes it via last-ack to closed`() async throws {
        let connection = try await establishedConnection()

        var fin = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1001))
        fin.flags = [.fin, .ack]
        let finAckResponse = await connection.receive(fin, payload: [])
        #expect(await connection.state == .closeWait)
        #expect(finAckResponse.count == 1)
        #expect(finAckResponse[0].flags.contains(.ack))
        #expect(finAckResponse[0].acknowledgmentNumber == TCPSequenceNumber(502))

        let ourFin = await connection.close()
        #expect(await connection.state == .lastAck)
        #expect(ourFin.count == 1)
        #expect(ourFin[0].flags.contains(.fin))
        #expect(ourFin[0].sequenceNumber == TCPSequenceNumber(1001))

        var finalAck = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(502), acknowledgmentNumber: .init(1002))
        finalAck.flags = [.ack]
        _ = await connection.receive(finalAck, payload: [])
        #expect(await connection.state == .closed)
    }

    @Test func `active close: local close() moves through fin-wait-1/fin-wait-2/time-wait to closed once the timer expires`() async throws {
        let connection = try await establishedConnection(timeWaitDuration: .seconds(1))

        let ourFin = await connection.close()
        #expect(await connection.state == .finWait1)
        #expect(ourFin.count == 1)
        #expect(ourFin[0].sequenceNumber == TCPSequenceNumber(1001))

        var ackOfFin = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1002))
        ackOfFin.flags = [.ack]
        _ = await connection.receive(ackOfFin, payload: [])
        #expect(await connection.state == .finWait2)

        var peerFin = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1002))
        peerFin.flags = [.fin, .ack]
        let response = await connection.receive(peerFin, payload: [])
        #expect(await connection.state == .timeWait)
        #expect(response.count == 1)
        #expect(response[0].acknowledgmentNumber == TCPSequenceNumber(502))

        // Timer hasn't expired yet.
        let beforeExpiry = await connection.advanceTime(by: .milliseconds(500))
        #expect(beforeExpiry.isEmpty)
        #expect(await connection.state == .timeWait)

        // Cumulative 1.1s, past the 1s configured TIME-WAIT duration.
        _ = await connection.advanceTime(by: .milliseconds(600))
        #expect(await connection.state == .closed)
    }

    @Test func `simultaneous close: both sides send FIN from fin-wait-1, moving through closing to time-wait`() async throws {
        let connection = try await establishedConnection(timeWaitDuration: .seconds(1))

        _ = await connection.close()
        #expect(await connection.state == .finWait1)

        // The peer's FIN arrives, but its ACK number doesn't yet cover our
        // own outstanding FIN -- neither side has acknowledged the other's
        // FIN yet, the defining feature of a simultaneous close.
        var peerFin = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1001))
        peerFin.flags = [.fin, .ack]
        let response = await connection.receive(peerFin, payload: [])
        #expect(await connection.state == .closing)
        #expect(response.count == 1)
        #expect(response[0].acknowledgmentNumber == TCPSequenceNumber(502))

        var ackOfOurFin = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(502), acknowledgmentNumber: .init(1002))
        ackOfOurFin.flags = [.ack]
        _ = await connection.receive(ackOfOurFin, payload: [])
        #expect(await connection.state == .timeWait)
    }

    @Test func `a single combined FIN+ACK-of-our-FIN segment while fin-wait-1 goes straight to time-wait`() async throws {
        // Not explicitly named in the brief's test list, but this is the
        // other legitimate way FIN-WAIT-1 can be left (RFC 793 §3.5): a
        // single inbound segment that both ACKs our FIN and carries the
        // peer's own FIN. Verifying it separately from the two-segment
        // "simultaneous close" test above guards against an implementation
        // that only handles the ACK and FIN arriving in separate segments.
        let connection = try await establishedConnection(timeWaitDuration: .seconds(1))
        _ = await connection.close()
        #expect(await connection.state == .finWait1)

        var combined = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1002))
        combined.flags = [.fin, .ack]
        _ = await connection.receive(combined, payload: [])
        #expect(await connection.state == .timeWait)
    }

    @Test func `an out-of-range ack during fin-wait-1 does not falsely acknowledge our FIN`() async throws {
        // Mirrors `TCPConnectionRetransmissionTests`' "an out-of-range ack
        // does not poison window-update state" test, applied to the new
        // FIN-acknowledgment guard this task adds: the range check
        // (SND.UNA < SEG.ACK <= SND.NXT) must run *before* the "does this
        // cover our FIN" check, exactly the ordering Task 9 had to learn the
        // hard way for SND.WL1/SND.WL2.
        let connection = try await establishedConnection()
        _ = await connection.close()
        #expect(await connection.state == .finWait1)

        var bogusAck = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(50_000))
        bogusAck.flags = [.ack]
        _ = await connection.receive(bogusAck, payload: [])
        #expect(await connection.state == .finWait1)  // unchanged

        var realAck = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1002))
        realAck.flags = [.ack]
        _ = await connection.receive(realAck, payload: [])
        #expect(await connection.state == .finWait2)  // the legitimate ack still works afterward
    }

    @Test func `an inbound RST while established immediately closes the connection and discards outstanding send state`() async throws {
        let connection = try await establishedConnection(senderMaximumSegmentSize: 10)
        let written = await connection.write(Array(0..<10).map { UInt8($0) })
        #expect(written.count == 1)  // now outstanding, tracked for retransmission

        var rst = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1001))
        rst.flags = [.rst]
        let response = await connection.receive(rst, payload: [])
        #expect(response.isEmpty)
        #expect(await connection.state == .closed)

        // If the outstanding segment above were still tracked, this would
        // retransmit it; a real reset must discard that state instead.
        let expired = await connection.advanceTime(by: .seconds(10))
        #expect(expired.isEmpty)
    }

    @Test func `an inbound RST while established discards buffered out-of-order read state too`() async throws {
        let connection = try await establishedConnection()

        var outOfOrder = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(510), acknowledgmentNumber: .init(1001))
        outOfOrder.flags = [.ack]
        _ = await connection.receive(outOfOrder, payload: [0xAA, 0xBB])

        var rst = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1001))
        rst.flags = [.rst]
        _ = await connection.receive(rst, payload: [])
        #expect(await connection.state == .closed)

        let read = await connection.read()
        #expect(read == nil)
    }

    @Test func `an inbound RST while fin-wait-1 immediately closes the connection`() async throws {
        let connection = try await establishedConnection()
        _ = await connection.close()
        #expect(await connection.state == .finWait1)

        var rst = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1002))
        rst.flags = [.rst]
        _ = await connection.receive(rst, payload: [])
        #expect(await connection.state == .closed)
    }

    @Test func `an inbound RST while close-wait immediately closes the connection`() async throws {
        let connection = try await establishedConnection()

        var fin = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1001))
        fin.flags = [.fin, .ack]
        _ = await connection.receive(fin, payload: [])
        #expect(await connection.state == .closeWait)

        var rst = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(502), acknowledgmentNumber: .init(1001))
        rst.flags = [.rst]
        _ = await connection.receive(rst, payload: [])
        #expect(await connection.state == .closed)
    }

    @Test func `an inbound RST while time-wait closes immediately without waiting out the timer`() async throws {
        let connection = try await establishedConnection(timeWaitDuration: .seconds(240))
        _ = await connection.close()

        var ackOfFin = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1002))
        ackOfFin.flags = [.ack]
        _ = await connection.receive(ackOfFin, payload: [])

        var peerFin = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1002))
        peerFin.flags = [.fin, .ack]
        _ = await connection.receive(peerFin, payload: [])
        #expect(await connection.state == .timeWait)

        var rst = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(502), acknowledgmentNumber: .init(1002))
        rst.flags = [.rst]
        _ = await connection.receive(rst, payload: [])
        #expect(await connection.state == .closed)
    }

    @Test func `an inbound RST while listen is ignored, per RFC 793's LISTEN-state rule`() async throws {
        let connection = TCPConnection(localISS: .init(1000))

        var rst = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(1), acknowledgmentNumber: .init(0))
        rst.flags = [.rst]
        let response = await connection.receive(rst, payload: [])
        #expect(response.isEmpty)
        #expect(await connection.state == .listen)
    }

    @Test func `an inbound RST while syn-received returns to listen rather than closed, per RFC 793's passive-open rule`() async throws {
        let connection = TCPConnection(localISS: .init(1000))

        var syn = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(500), acknowledgmentNumber: .init(0))
        syn.flags = [.syn]
        _ = await connection.receive(syn, payload: [])
        #expect(await connection.state == .synReceived)

        // RFC 793 §3.9's sequence check now runs before the RST bit is
        // honored, in SYN-RECEIVED as much as in any other synchronized
        // state -- so a RST whose SEG.SEQ falls outside the receive window
        // (RCV.NXT is 501 here: the peer's ISN of 500, plus one for the SYN;
        // RCV.WND is this stack's fixed 65535) is dropped outright, and
        // unlike any other unacceptable segment it isn't even answered with
        // an ACK.
        var strayRst = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(500_000), acknowledgmentNumber: .init(0))
        strayRst.flags = [.rst]
        let strayResponse = await connection.receive(strayRst, payload: [])
        #expect(strayResponse.isEmpty)  // dropped silently, not even an ACK
        #expect(await connection.state == .synReceived)  // unaffected

        // A RST that *is* inside the receive window still returns this
        // passively-opened connection to LISTEN, exactly as before.
        var rst = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(999), acknowledgmentNumber: .init(0))
        rst.flags = [.rst]
        let response = await connection.receive(rst, payload: [])
        #expect(response.isEmpty)
        #expect(await connection.state == .listen)  // not .closed

        // Prove the reset was real (not just a relabeling): a fresh SYN is
        // accepted normally, exactly as if this were a brand-new connection.
        var newSyn = TCPHeader(sourcePort: 6000, destinationPort: 80, sequenceNumber: .init(2000), acknowledgmentNumber: .init(0))
        newSyn.flags = [.syn]
        let response2 = await connection.receive(newSyn, payload: [])
        #expect(await connection.state == .synReceived)
        #expect(response2.count == 1)
        #expect(response2[0].acknowledgmentNumber == TCPSequenceNumber(2001))
    }
}

/// Drives a `TCPConnection` through a full handshake for tests that need an
/// established connection as their starting point. Mirrors
/// `TCPConnectionRetransmissionTests.swift`'s private helper of the same
/// name/shape, duplicated here (rather than shared) since each test file's
/// helper is `private` to that file.
private func establishedConnection(
    senderMaximumSegmentSize: Int = 536,
    timeWaitDuration: Duration = .seconds(240)
) async throws -> TCPConnection {
    let connection = TCPConnection(
        localISS: .init(1000),
        senderMaximumSegmentSize: senderMaximumSegmentSize,
        timeWaitDuration: timeWaitDuration
    )
    var syn = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(500), acknowledgmentNumber: .init(0))
    syn.flags = [.syn]
    _ = await connection.receive(syn, payload: [])
    var ack = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1001))
    ack.flags = [.ack]
    _ = await connection.receive(ack, payload: [])
    return connection
}
