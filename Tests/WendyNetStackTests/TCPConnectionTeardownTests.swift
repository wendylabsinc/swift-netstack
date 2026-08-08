import Testing
@testable import WendyNetStack

@Suite struct `tcp connection window scaling and timestamps` {
    @Test func `window scale negotiated when both sides offer it multiplies the effective receive window`() async throws {
        let connection = TCPConnection(localISS: .init(1000), localWindowScaleShift: 2)

        var syn = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(500), acknowledgmentNumber: .init(0))
        syn.flags = [.syn]
        syn.options.windowScale = 3  // peer offers shift 3
        let synAckResponse = await outboundSegments(from: connection) {
            await connection.receive(syn, payload: [])
        }
        #expect(synAckResponse.count == 1)
        // Our own offered shift is echoed in the SYN-ACK -- not the peer's.
        #expect(synAckResponse[0].header.options.windowScale == 2)

        var ack = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1001))
        ack.flags = [.ack]
        await outboundSegments(from: connection) {
            await connection.receive(ack, payload: [])
        }

        // Peer advertises a raw wire window of 100. Since both sides
        // offered window scaling, the negotiated shift (the peer's offered
        // 3) means the *effective* window is 100 << 3 = 800 -- without the
        // wire `TCPHeader.window` field itself ever being mutated anywhere.
        var windowUpdate = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(600), acknowledgmentNumber: .init(1001))
        windowUpdate.flags = [.ack]
        windowUpdate.window = 100
        await outboundSegments(from: connection) {
            await connection.receive(windowUpdate, payload: [])
        }

        #expect(await connection.debugEffectiveReceiverWindow == 800)
    }

    @Test func `window scale offered only by the peer -- not by the local side -- is not negotiated`() async throws {
        let connection = TCPConnection(localISS: .init(1000), localWindowScaleShift: nil)

        var syn = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(500), acknowledgmentNumber: .init(0))
        syn.flags = [.syn]
        syn.options.windowScale = 5  // the peer offers, we don't
        let synAckResponse = await outboundSegments(from: connection) {
            await connection.receive(syn, payload: [])
        }
        #expect(synAckResponse.count == 1)
        #expect(synAckResponse[0].header.options.windowScale == nil)

        var ack = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1001))
        ack.flags = [.ack]
        await outboundSegments(from: connection) {
            await connection.receive(ack, payload: [])
        }

        var windowUpdate = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(600), acknowledgmentNumber: .init(1001))
        windowUpdate.flags = [.ack]
        windowUpdate.window = 100
        await outboundSegments(from: connection) {
            await connection.receive(windowUpdate, payload: [])
        }

        // Unscaled: negotiation requires *both* sides to have offered it.
        #expect(await connection.debugEffectiveReceiverWindow == 100)
    }

    @Test func `window scale offered only by the local side -- not by the peer -- is not negotiated`() async throws {
        let connection = TCPConnection(localISS: .init(1000), localWindowScaleShift: 4)

        var syn = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(500), acknowledgmentNumber: .init(0))
        syn.flags = [.syn]  // no windowScale option from the peer
        let synAckResponse = await outboundSegments(from: connection) {
            await connection.receive(syn, payload: [])
        }
        #expect(synAckResponse.count == 1)
        // Even though we're configured to offer it, we withhold it here
        // since the peer's SYN never offered it either.
        #expect(synAckResponse[0].header.options.windowScale == nil)

        var ack = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1001))
        ack.flags = [.ack]
        await outboundSegments(from: connection) {
            await connection.receive(ack, payload: [])
        }

        var windowUpdate = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(600), acknowledgmentNumber: .init(1001))
        windowUpdate.flags = [.ack]
        windowUpdate.window = 100
        await outboundSegments(from: connection) {
            await connection.receive(windowUpdate, payload: [])
        }

        #expect(await connection.debugEffectiveReceiverWindow == 100)
    }

    @Test func `timestamp option, once negotiated, is echoed on every subsequent segment with a monotonic value`() async throws {
        let connection = TCPConnection(localISS: .init(1000), offersTimestamps: true)

        var syn = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(500), acknowledgmentNumber: .init(0))
        syn.flags = [.syn]
        syn.options.timestamp = (value: 5000, echoReply: 0)
        let synAckResponse = await outboundSegments(from: connection) {
            await connection.receive(syn, payload: [])
        }
        #expect(synAckResponse.count == 1)
        #expect(synAckResponse[0].header.options.timestamp?.echoReply == 5000)

        var ack = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1001))
        ack.flags = [.ack]
        ack.options.timestamp = (value: 5001, echoReply: synAckResponse[0].header.options.timestamp?.value ?? 0)
        await outboundSegments(from: connection) {
            await connection.receive(ack, payload: [])
        }

        var data1 = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1001))
        data1.flags = [.ack]
        data1.options.timestamp = (value: 5002, echoReply: 0)
        let response1 = await outboundSegments(from: connection) {
            await connection.receive(data1, payload: [0x01])
        }
        #expect(response1.count == 1)
        #expect(response1[0].header.options.timestamp?.echoReply == 5002)
        let firstValue = response1[0].header.options.timestamp?.value

        var data2 = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(502), acknowledgmentNumber: .init(1001))
        data2.flags = [.ack]
        data2.options.timestamp = (value: 5003, echoReply: 0)
        let response2 = await outboundSegments(from: connection) {
            await connection.receive(data2, payload: [0x02])
        }
        #expect(response2.count == 1)
        #expect(response2[0].header.options.timestamp?.echoReply == 5003)
        let secondValue = response2[0].header.options.timestamp?.value

        #expect(firstValue != nil && secondValue != nil)
        #expect(secondValue! >= firstValue!)  // monotonically non-decreasing
    }

    @Test func `timestamp is never attached once negotiation fails because the peer's SYN did not offer it`() async throws {
        let connection = TCPConnection(localISS: .init(1000), offersTimestamps: true)

        var syn = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(500), acknowledgmentNumber: .init(0))
        syn.flags = [.syn]  // no timestamp option from the peer
        let synAckResponse = await outboundSegments(from: connection) {
            await connection.receive(syn, payload: [])
        }
        #expect(synAckResponse.count == 1)
        #expect(synAckResponse[0].header.options.timestamp == nil)

        var ack = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1001))
        ack.flags = [.ack]
        await outboundSegments(from: connection) {
            await connection.receive(ack, payload: [])
        }

        var data = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1001))
        data.flags = [.ack]
        let response = await outboundSegments(from: connection) {
            await connection.receive(data, payload: [0x01])
        }
        #expect(response.count == 1)
        #expect(response[0].header.options.timestamp == nil)
    }
}

@Suite struct `tcp connection close sequence` {
    @Test func `passive close: peer FIN moves to close-wait, then local close() completes it via last-ack to closed`() async throws {
        let connection = try await establishedConnection()

        var fin = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1001))
        fin.flags = [.fin, .ack]
        let finAckResponse = await outboundSegments(from: connection) {
            await connection.receive(fin, payload: [])
        }
        #expect(await connection.state == .closeWait)
        #expect(finAckResponse.count == 1)
        #expect(finAckResponse[0].header.flags.contains(.ack))
        #expect(finAckResponse[0].header.acknowledgmentNumber == TCPSequenceNumber(502))

        let ourFin = await outboundSegments(from: connection) {
            await connection.close()
        }
        #expect(await connection.state == .lastAck)
        #expect(ourFin.count == 1)
        #expect(ourFin[0].header.flags.contains(.fin))
        #expect(ourFin[0].header.sequenceNumber == TCPSequenceNumber(1001))

        var finalAck = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(502), acknowledgmentNumber: .init(1002))
        finalAck.flags = [.ack]
        await outboundSegments(from: connection) {
            await connection.receive(finalAck, payload: [])
        }
        #expect(await connection.state == .closed)
    }

    @Test func `active close: local close() moves through fin-wait-1/fin-wait-2/time-wait to closed once the timer expires`() async throws {
        let connection = try await establishedConnection(timeWaitDuration: .seconds(1))

        let ourFin = await outboundSegments(from: connection) {
            await connection.close()
        }
        #expect(await connection.state == .finWait1)
        #expect(ourFin.count == 1)
        #expect(ourFin[0].header.sequenceNumber == TCPSequenceNumber(1001))

        var ackOfFin = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1002))
        ackOfFin.flags = [.ack]
        await outboundSegments(from: connection) {
            await connection.receive(ackOfFin, payload: [])
        }
        #expect(await connection.state == .finWait2)

        var peerFin = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1002))
        peerFin.flags = [.fin, .ack]
        let response = await outboundSegments(from: connection) {
            await connection.receive(peerFin, payload: [])
        }
        #expect(await connection.state == .timeWait)
        #expect(response.count == 1)
        #expect(response[0].header.acknowledgmentNumber == TCPSequenceNumber(502))

        // Timer hasn't expired yet -- and nothing outstanding remains that
        // could be retransmitted either.
        let beforeExpiry = await outboundSegments(from: connection) {
            await connection.advanceTime(by: .milliseconds(500))
        }
        #expect(beforeExpiry.isEmpty)
        #expect(await connection.state == .timeWait)

        // Cumulative 1.1s, past the 1s configured TIME-WAIT duration.
        await outboundSegments(from: connection) {
            await connection.advanceTime(by: .milliseconds(600))
        }
        #expect(await connection.state == .closed)
    }

    @Test func `simultaneous close: both sides send FIN from fin-wait-1, moving through closing to time-wait`() async throws {
        let connection = try await establishedConnection(timeWaitDuration: .seconds(1))

        let ourFin = await outboundSegments(from: connection) {
            await connection.close()
        }
        #expect(ourFin.count == 1)
        #expect(await connection.state == .finWait1)

        // The peer's FIN arrives, but its ACK number doesn't yet cover our
        // own outstanding FIN -- neither side has acknowledged the other's
        // FIN yet, the defining feature of a simultaneous close.
        var peerFin = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1001))
        peerFin.flags = [.fin, .ack]
        let response = await outboundSegments(from: connection) {
            await connection.receive(peerFin, payload: [])
        }
        #expect(await connection.state == .closing)
        #expect(response.count == 1)
        #expect(response[0].header.acknowledgmentNumber == TCPSequenceNumber(502))

        var ackOfOurFin = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(502), acknowledgmentNumber: .init(1002))
        ackOfOurFin.flags = [.ack]
        await outboundSegments(from: connection) {
            await connection.receive(ackOfOurFin, payload: [])
        }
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
        let ourFin = await outboundSegments(from: connection) {
            await connection.close()
        }
        #expect(ourFin.count == 1)
        #expect(await connection.state == .finWait1)

        var combined = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1002))
        combined.flags = [.fin, .ack]
        let response = await outboundSegments(from: connection) {
            await connection.receive(combined, payload: [])
        }
        #expect(response.count == 1)  // our ACK of the peer's FIN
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
        let ourFin = await outboundSegments(from: connection) {
            await connection.close()
        }
        #expect(ourFin.count == 1)
        #expect(await connection.state == .finWait1)

        var bogusAck = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(50_000))
        bogusAck.flags = [.ack]
        let onBogusAck = await outboundSegments(from: connection) {
            await connection.receive(bogusAck, payload: [])
        }
        #expect(onBogusAck.isEmpty)
        #expect(await connection.state == .finWait1)  // unchanged

        var realAck = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1002))
        realAck.flags = [.ack]
        await outboundSegments(from: connection) {
            await connection.receive(realAck, payload: [])
        }
        #expect(await connection.state == .finWait2)  // the legitimate ack still works afterward
    }

    @Test func `close() defers the FIN until window-blocked data has actually been sent`() async throws {
        // RFC 793 §3.5 defines CLOSE as "queue this until all preceding
        // SENDs have been segmentized, then form a FIN segment and send it".
        // Emitting the FIN while `outboundBuffer` still holds data would put
        // it at a sequence number covering bytes the peer never receives --
        // a clean-looking stream termination with a silent hole in it.
        let connection = try await establishedConnection(senderMaximumSegmentSize: 10)

        // The peer advertises only a 10-byte window, so only the first of
        // the two 10-byte chunks below can go out.
        var smallWindow = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1001))
        smallWindow.flags = [.ack]
        smallWindow.window = 10
        await outboundSegments(from: connection) {
            await connection.receive(smallWindow, payload: [])
        }

        let written = await outboundSegments(from: connection) {
            await connection.write(Array(0..<20).map { UInt8($0) })
        }
        #expect(written.count == 1)
        #expect(written[0].payload == Array(0..<10).map { UInt8($0) })

        let immediate = await outboundSegments(from: connection) {
            await connection.close()
        }
        #expect(immediate.isEmpty)  // no FIN yet
        #expect(await connection.state == .established)

        // The peer acknowledges the first chunk and reopens its window.
        var ackAndReopen = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1011))
        ackAndReopen.flags = [.ack]
        ackAndReopen.window = 65535
        let released = await outboundSegments(from: connection) {
            await connection.receive(ackAndReopen, payload: [])
        }

        #expect(released.count == 2)
        #expect(released[0].header.sequenceNumber == TCPSequenceNumber(1011))
        #expect(released[0].payload == Array(10..<20).map { UInt8($0) })  // not one byte dropped
        #expect(released[1].header.flags.contains(.fin))
        #expect(released[1].header.sequenceNumber == TCPSequenceNumber(1021))  // *after* the data
        #expect(await connection.state == .finWait1)
    }

    @Test func `close-wait keeps processing acks and releases a pending FIN once the window reopens`() async throws {
        // The passive-close half of the same defect: `.closeWait` used to
        // discard every inbound segment outright, so an ACK arriving there
        // neither drained the retransmission queue nor reopened the send
        // window -- and a close pending on that window could never complete.
        let connection = try await establishedConnection(senderMaximumSegmentSize: 10)

        var smallWindow = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1001))
        smallWindow.flags = [.ack]
        smallWindow.window = 10
        await outboundSegments(from: connection) {
            await connection.receive(smallWindow, payload: [])
        }

        let written = await outboundSegments(from: connection) {
            await connection.write(Array(0..<20).map { UInt8($0) })
        }
        #expect(written.count == 1)  // only the one chunk the window admits

        var peerFin = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1001))
        peerFin.flags = [.fin, .ack]
        let onPeerFin = await outboundSegments(from: connection) {
            await connection.receive(peerFin, payload: [])
        }
        #expect(onPeerFin.count == 1)  // our ACK of the peer's FIN
        #expect(await connection.state == .closeWait)

        let immediate = await outboundSegments(from: connection) {
            await connection.close()
        }
        #expect(immediate.isEmpty)  // no FIN yet
        #expect(await connection.state == .closeWait)

        var ackAndReopen = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(502), acknowledgmentNumber: .init(1011))
        ackAndReopen.flags = [.ack]
        ackAndReopen.window = 65535
        let released = await outboundSegments(from: connection) {
            await connection.receive(ackAndReopen, payload: [])
        }

        #expect(released.count == 2)
        #expect(released[0].payload == Array(10..<20).map { UInt8($0) })
        #expect(released[1].header.flags.contains(.fin))
        #expect(await connection.state == .lastAck)
    }

    @Test func `a lost FIN is retransmitted once the RTO elapses`() async throws {
        // RFC 793 requires the FIN to be retransmitted like any other
        // sequence-consuming segment. It used never to be queued at all, so
        // in FIN-WAIT-1 / LAST-ACK -- where it is typically the only thing in
        // flight -- a single dropped FIN wedged the connection forever.
        let connection = try await establishedConnection()

        let fin = await outboundSegments(from: connection) {
            await connection.close()
        }
        #expect(fin.count == 1)
        #expect(await connection.state == .finWait1)

        let retransmitted = await outboundSegments(from: connection) {
            await connection.advanceTime(by: .seconds(2))
        }
        #expect(retransmitted.count == 1)
        #expect(retransmitted[0].header.flags.contains(.fin))
        #expect(retransmitted[0].header.sequenceNumber == TCPSequenceNumber(1001))
        #expect(retransmitted[0].payload.isEmpty)
    }

    @Test func `an ack received while closing drains the retransmission queue instead of retransmitting forever`() async throws {
        // `processInboundAcknowledgment` used to be reachable only from
        // `.established`, so data acknowledged during the close sequence
        // stayed queued -- and `advanceTime` happily retransmitted it on
        // every RTO, from FIN-WAIT-2, TIME-WAIT and CLOSED alike.
        let connection = try await establishedConnection(senderMaximumSegmentSize: 10)
        let written = await outboundSegments(from: connection) {
            await connection.write(Array(0..<10).map { UInt8($0) })
        }
        #expect(written.count == 1)

        let ourFin = await outboundSegments(from: connection) {
            await connection.close()
        }
        #expect(ourFin.count == 1)
        #expect(await connection.state == .finWait1)

        var ackOfEverything = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1012))
        ackOfEverything.flags = [.ack]
        ackOfEverything.window = 65535
        await outboundSegments(from: connection) {
            await connection.receive(ackOfEverything, payload: [])
        }
        #expect(await connection.state == .finWait2)

        let afterTimeout = await outboundSegments(from: connection) {
            await connection.advanceTime(by: .seconds(10))
        }
        #expect(afterTimeout.isEmpty)
    }

    @Test func `entering time-wait discards outstanding send state and advanceTime stays silent through closed`() async throws {
        let connection = try await establishedConnection(senderMaximumSegmentSize: 10, timeWaitDuration: .seconds(1))
        let written = await outboundSegments(from: connection) {
            await connection.write(Array(0..<10).map { UInt8($0) })
        }
        #expect(written.count == 1)
        let ourFin = await outboundSegments(from: connection) {
            await connection.close()
        }
        #expect(ourFin.count == 1)

        // A single segment that both acknowledges everything this side sent
        // (data + FIN) and carries the peer's own FIN: FIN-WAIT-1 straight
        // to TIME-WAIT.
        var combined = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1012))
        combined.flags = [.fin, .ack]
        combined.window = 65535
        let onCombined = await outboundSegments(from: connection) {
            await connection.receive(combined, payload: [])
        }
        #expect(onCombined.count == 1)  // our ACK of the peer's FIN
        #expect(await connection.state == .timeWait)

        let duringTimeWait = await outboundSegments(from: connection) {
            await connection.advanceTime(by: .milliseconds(500))
        }
        #expect(duringTimeWait.isEmpty)

        await outboundSegments(from: connection) {
            await connection.advanceTime(by: .milliseconds(600))
        }
        #expect(await connection.state == .closed)
        let afterClosed = await outboundSegments(from: connection) {
            await connection.advanceTime(by: .seconds(60))
        }
        #expect(afterClosed.isEmpty)
    }

    @Test func `an inbound RST while established immediately closes the connection and discards outstanding send state`() async throws {
        let connection = try await establishedConnection(senderMaximumSegmentSize: 10)
        let written = await outboundSegments(from: connection) {
            await connection.write(Array(0..<10).map { UInt8($0) })
        }
        #expect(written.count == 1)  // now outstanding, tracked for retransmission

        var rst = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1001))
        rst.flags = [.rst]
        let response = await outboundSegments(from: connection) {
            await connection.receive(rst, payload: [])
        }
        #expect(response.isEmpty)  // an in-window RST is never answered
        #expect(await connection.state == .closed)

        // If the outstanding segment above were still tracked, this would
        // retransmit it; a real reset must discard that state instead.
        let expired = await outboundSegments(from: connection) {
            await connection.advanceTime(by: .seconds(10))
        }
        #expect(expired.isEmpty)
    }

    @Test func `an inbound RST while established discards buffered out-of-order read state too`() async throws {
        let connection = try await establishedConnection()

        var outOfOrder = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(510), acknowledgmentNumber: .init(1001))
        outOfOrder.flags = [.ack]
        let duplicateAck = await outboundSegments(from: connection) {
            await connection.receive(outOfOrder, payload: [0xAA, 0xBB])
        }
        #expect(duplicateAck.count == 1)

        var rst = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1001))
        rst.flags = [.rst]
        var delivered: [[UInt8]] = []
        await outboundSegments(from: connection) {
            delivered = await inboundChunks(from: connection) {
                await connection.receive(rst, payload: [])
            }
        }
        #expect(await connection.state == .closed)

        // The buffered out-of-order bytes are discarded, not flushed out
        // ahead of the reset's end-of-stream: an abort delivers nothing.
        #expect(delivered.isEmpty)
    }

    @Test func `an inbound RST while fin-wait-1 immediately closes the connection`() async throws {
        let connection = try await establishedConnection()
        let ourFin = await outboundSegments(from: connection) {
            await connection.close()
        }
        #expect(ourFin.count == 1)
        #expect(await connection.state == .finWait1)

        var rst = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1002))
        rst.flags = [.rst]
        await outboundSegments(from: connection) {
            await connection.receive(rst, payload: [])
        }
        #expect(await connection.state == .closed)
    }

    @Test func `an inbound RST while close-wait immediately closes the connection`() async throws {
        let connection = try await establishedConnection()

        var fin = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1001))
        fin.flags = [.fin, .ack]
        let finAck = await outboundSegments(from: connection) {
            await connection.receive(fin, payload: [])
        }
        #expect(finAck.count == 1)
        #expect(await connection.state == .closeWait)

        var rst = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(502), acknowledgmentNumber: .init(1001))
        rst.flags = [.rst]
        await outboundSegments(from: connection) {
            await connection.receive(rst, payload: [])
        }
        #expect(await connection.state == .closed)
    }

    @Test func `an inbound RST while time-wait closes immediately without waiting out the timer`() async throws {
        let connection = try await establishedConnection(timeWaitDuration: .seconds(240))
        let ourFin = await outboundSegments(from: connection) {
            await connection.close()
        }
        #expect(ourFin.count == 1)

        var ackOfFin = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1002))
        ackOfFin.flags = [.ack]
        await outboundSegments(from: connection) {
            await connection.receive(ackOfFin, payload: [])
        }

        var peerFin = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1002))
        peerFin.flags = [.fin, .ack]
        let onPeerFin = await outboundSegments(from: connection) {
            await connection.receive(peerFin, payload: [])
        }
        #expect(onPeerFin.count == 1)  // our ACK of the peer's FIN
        #expect(await connection.state == .timeWait)

        var rst = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(502), acknowledgmentNumber: .init(1002))
        rst.flags = [.rst]
        await outboundSegments(from: connection) {
            await connection.receive(rst, payload: [])
        }
        #expect(await connection.state == .closed)
    }

    @Test func `an inbound RST while listen is ignored, per RFC 793's LISTEN-state rule`() async throws {
        let connection = TCPConnection(localISS: .init(1000))

        var rst = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(1), acknowledgmentNumber: .init(0))
        rst.flags = [.rst]
        let response = await outboundSegments(from: connection) {
            await connection.receive(rst, payload: [])
        }
        #expect(response.isEmpty)
        #expect(await connection.state == .listen)
    }

    @Test func `an inbound RST while syn-received returns to listen rather than closed, per RFC 793's passive-open rule`() async throws {
        let connection = TCPConnection(localISS: .init(1000))

        var syn = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(500), acknowledgmentNumber: .init(0))
        syn.flags = [.syn]
        let synAck = await outboundSegments(from: connection) {
            await connection.receive(syn, payload: [])
        }
        #expect(synAck.count == 1)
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
        let strayResponse = await outboundSegments(from: connection) {
            await connection.receive(strayRst, payload: [])
        }
        #expect(strayResponse.isEmpty)  // dropped silently, not even an ACK
        #expect(await connection.state == .synReceived)  // unaffected

        // A RST that *is* inside the receive window still returns this
        // passively-opened connection to LISTEN, exactly as before.
        var rst = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(999), acknowledgmentNumber: .init(0))
        rst.flags = [.rst]
        let response = await outboundSegments(from: connection) {
            await connection.receive(rst, payload: [])
        }
        #expect(response.isEmpty)
        #expect(await connection.state == .listen)  // not .closed

        // Prove the reset was real (not just a relabeling): a fresh SYN is
        // accepted normally, exactly as if this were a brand-new connection.
        var newSyn = TCPHeader(sourcePort: 6000, destinationPort: 80, sequenceNumber: .init(2000), acknowledgmentNumber: .init(0))
        newSyn.flags = [.syn]
        let response2 = await outboundSegments(from: connection) {
            await connection.receive(newSyn, payload: [])
        }
        #expect(await connection.state == .synReceived)
        #expect(response2.count == 1)
        #expect(response2[0].header.acknowledgmentNumber == TCPSequenceNumber(2001))
    }

    @Test func `an out-of-window RST riding along with a SYN flag while syn-received is still rejected`() async throws {
        // The duplicate-opening-SYN carve-out exists so a retransmitted SYN
        // (which sits at `remoteISN`, one octet *behind* RCV.NXT, and is
        // therefore formally unacceptable) can still be re-answered with the
        // identical SYN-ACK. It keyed off nothing but the SYN flag, so a
        // segment carrying `[.syn, .rst]` inherited the same free pass and
        // tore down an in-progress handshake from anywhere in sequence space
        // -- reopening, for one segment shape, exactly the blind-reset hole
        // the acceptability check was added to close.
        let connection = TCPConnection(localISS: .init(1000))

        var syn = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(500), acknowledgmentNumber: .init(0))
        syn.flags = [.syn]
        let firstSynAck = await outboundSegments(from: connection) {
            await connection.receive(syn, payload: [])
        }
        #expect(firstSynAck.count == 1)
        #expect(await connection.state == .synReceived)

        var disguisedReset = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(500_000), acknowledgmentNumber: .init(0))
        disguisedReset.flags = [.syn, .rst]
        let response = await outboundSegments(from: connection) {
            await connection.receive(disguisedReset, payload: [])
        }
        #expect(response.isEmpty)  // unacceptable RST: dropped silently, no ACK
        #expect(await connection.state == .synReceived)  // handshake survives

        // The carve-out itself is untouched: a genuine retransmitted SYN,
        // still one octet behind RCV.NXT and still carrying no RST bit, is
        // re-answered with the byte-for-byte identical SYN-ACK.
        var retransmittedSyn = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(500), acknowledgmentNumber: .init(0))
        retransmittedSyn.flags = [.syn]
        let synAck = await outboundSegments(from: connection) {
            await connection.receive(retransmittedSyn, payload: [])
        }
        #expect(synAck.count == 1)
        #expect(synAck[0].header.flags == [.syn, .ack])
        #expect(synAck[0].header.acknowledgmentNumber == TCPSequenceNumber(501))
        #expect(await connection.state == .synReceived)

        // And an in-window `[.syn, .rst]` is still honored -- the fix
        // sequence-validates such a segment rather than ignoring it.
        var inWindowReset = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(999), acknowledgmentNumber: .init(0))
        inWindowReset.flags = [.syn, .rst]
        await outboundSegments(from: connection) {
            await connection.receive(inWindowReset, payload: [])
        }
        #expect(await connection.state == .listen)
    }

    @Test func `returning to listen leaves no state carried over from the aborted peer's attempt`() async {
        // `returnToListen()` cleared sequence numbers, ports and buffers but
        // left `congestionController`, `retransmissionTimer`,
        // `receiverWindow`, `mostRecentPeerTimestampValue` and
        // `nextTimestampValue` untouched -- so a connection RST'd mid-attempt
        // came back to LISTEN carrying the previous peer's congestion state,
        // backed-off RTO and timestamp clock, and applied all of it to a
        // completely different peer's brand-new connection.
        let connection = TCPConnection(localISS: .init(1000), offersTimestamps: true)

        var firstSyn = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(500), acknowledgmentNumber: .init(0))
        firstSyn.flags = [.syn]
        firstSyn.options.timestamp = (value: 90_000, echoReply: 0)
        let firstSynAck = await outboundSegments(from: connection) {
            await connection.receive(firstSyn, payload: [])
        }
        #expect(firstSynAck.count == 1)
        #expect(firstSynAck[0].header.options.timestamp?.value == 0)  // this side's TSval clock starts at 0
        #expect(firstSynAck[0].header.options.timestamp?.echoReply == 90_000)

        var rst = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(0))
        rst.flags = [.rst]
        await outboundSegments(from: connection) {
            await connection.receive(rst, payload: [])
        }
        #expect(await connection.state == .listen)

        // Everything a brand-new `TCPConnection` would have.
        #expect(await connection.debugCurrentRTO == .seconds(1))  // RFC 6298 §2.1's pre-measurement value
        #expect(await connection.debugEffectiveReceiverWindow == Int(UInt16.max))

        // A different peer's connection attempt starts from a fresh TSval
        // clock, not one advanced by the aborted attempt above.
        var secondSyn = TCPHeader(sourcePort: 6000, destinationPort: 80, sequenceNumber: .init(2000), acknowledgmentNumber: .init(0))
        secondSyn.flags = [.syn]
        secondSyn.options.timestamp = (value: 12, echoReply: 0)
        let secondSynAck = await outboundSegments(from: connection) {
            await connection.receive(secondSyn, payload: [])
        }
        #expect(secondSynAck.count == 1)
        #expect(secondSynAck[0].header.options.timestamp?.value == 0)
        #expect(secondSynAck[0].header.options.timestamp?.echoReply == 12)
    }
}

/// RFC 793 §3.8's ABORT — the locally-initiated abrupt teardown, as opposed to
/// the inbound-RST teardown the suite above covers. The distinguishing
/// requirement is that an abort must *emit* a reset (the peer has no idea yet),
/// where receiving one never does; everything else it must do is exactly what
/// `resetConnection()` already did for the inbound direction.
@Suite struct `tcp connection abort` {
    @Test func `abort() while established emits a RST at SND.NXT and closes, discarding outstanding send state`() async throws {
        let connection = try await establishedConnection(senderMaximumSegmentSize: 10)
        let written = await outboundSegments(from: connection) {
            await connection.write(Array(0..<10).map { UInt8($0) })
        }
        #expect(written.count == 1)  // now outstanding, tracked for retransmission

        let reset = await outboundSegments(from: connection) {
            await connection.abort()
        }

        // RFC 793 §3.8: "Send a reset segment: <SEQ=SND.NXT><CTL=RST>."
        // SND.NXT is `localISS + 1` (1001) plus the ten bytes just sent.
        #expect(reset.count == 1)
        #expect(reset[0].header.flags == [.rst])
        #expect(reset[0].header.sequenceNumber == TCPSequenceNumber(1011))
        #expect(reset[0].payload.isEmpty)
        // Addressed in this side's own send direction, like `dataSegment`/
        // `finHeader` — not by swapping some inbound segment's ports, since
        // an abort answers no segment at all.
        #expect(reset[0].header.sourcePort == 80)
        #expect(reset[0].header.destinationPort == 5000)

        #expect(await connection.state == .closed)

        // Exactly the discard an inbound RST performs: the segment written
        // above must not be retransmitted after the abort.
        let expired = await outboundSegments(from: connection) {
            await connection.advanceTime(by: .seconds(10))
        }
        #expect(expired.isEmpty)
    }

    @Test func `abort() ends the inbound stream even with a consumer already awaiting, delivering no buffered bytes`() async throws {
        let connection = try await establishedConnection()

        // Buffer an out-of-order segment: an abort must discard it rather
        // than race it out ahead of the end-of-stream.
        var outOfOrder = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(510), acknowledgmentNumber: .init(1001))
        outOfOrder.flags = [.ack]
        let duplicateAck = await outboundSegments(from: connection) {
            await connection.receive(outOfOrder, payload: [0xAA, 0xBB])
        }
        #expect(duplicateAck.count == 1)

        async let waited = connection.inbound.first { _ in true }
        // Let the waiter actually reach its suspension point before the abort
        // lands — not load-bearing for the assertion, only for the scenario.
        await Task.yield()

        await outboundSegments(from: connection) {
            await connection.abort()
        }

        #expect(await connection.state == .closed)
        #expect(await waited == nil)
    }

    @Test func `the RST abort() emits is acceptable to a real peer whose RCV.NXT has caught up, which closes without answering it`() async throws {
        // The point of the sequence number `abort()` picks: a peer runs RFC
        // 793 §3.9's acceptability test on it *before* its RST branch, and an
        // unacceptable RST is silently dropped (per §3.9's RST carve-out) —
        // leaving the peer wedged, not reset. A real second `TCPConnection`
        // is what proves the RST actually landed, since `state == .closed`
        // below is the only observable evidence either way (an unacceptable
        // RST draws no response at all, so `clientResponse.isEmpty` alone
        // can't distinguish "accepted" from "silently dropped").
        //
        // This is the *settled* case: every byte the server sent has been
        // delivered, so the RST's SND.NXT lands exactly on the client's
        // RCV.NXT — §3.9's lower bound, inclusive. The genuinely-ahead case is
        // the next test.
        let (client, server) = try await connectedPair()

        let serverData = await outboundSegments(from: server) {
            await server.write([1, 2, 3, 4, 5])
        }
        #expect(serverData.count == 1)
        await outboundSegments(from: client) {
            await client.receive(serverData[0].header, payload: serverData[0].payload)
        }

        let reset = await outboundSegments(from: server) {
            await server.abort()
        }
        #expect(reset.count == 1)
        #expect(reset[0].header.flags == [.rst])
        // One past the five delivered bytes: exactly the client's RCV.NXT.
        #expect(reset[0].header.sequenceNumber == serverData[0].header.sequenceNumber + 5)

        let clientResponse = await outboundSegments(from: client) {
            await client.receive(reset[0].header, payload: reset[0].payload)
        }
        // An in-window RST draws no response, acceptable or not — §3.9's
        // carve-out is silent-drop either way. `state == .closed` (not this
        // emptiness check alone) is what actually proves the RST was accepted
        // and applied, rather than silently dropped as unacceptable.
        #expect(clientResponse.isEmpty)
        #expect(await client.state == .closed)
    }

    @Test func `the RST abort() emits is still acceptable with data in flight, where SND.NXT is ahead of the peer's RCV.NXT`() async throws {
        // The case that actually exercises the *choice* of SND.NXT rather than
        // just the equal boundary: the server's data segment is deliberately
        // never delivered, so when the abort fires, SND.NXT sits five octets
        // beyond anything the client has seen. §3.9's window test has to accept
        // it on the strength of RCV.WND alone.
        //
        // Worth knowing (and not something this stack can assert on its own):
        // a stricter RFC 5961 peer — Darwin's own stack, which is the real peer
        // on device — answers an ahead-of-RCV.NXT reset with a challenge ACK
        // rather than resetting. Since `abort()` has already moved this side to
        // `.closed`, that challenge would go unanswered and the app's socket
        // would fall back to timing out. Using SND.NXT is still the standard
        // choice (RFC 793 §3.8, and Linux's `tcp_send_active_reset` does the
        // same), so this documents the residual rather than working around it.
        let (client, server) = try await connectedPair()

        let serverData = await outboundSegments(from: server) {
            await server.write([1, 2, 3, 4, 5])
        }
        #expect(serverData.count == 1)
        // Deliberately NOT delivered to the client.

        let reset = await outboundSegments(from: server) {
            await server.abort()
        }
        #expect(reset.count == 1)
        #expect(reset[0].header.flags == [.rst])
        // Genuinely ahead: the client's RCV.NXT is still at the data segment's
        // own start, and the reset sits five octets past it.
        #expect(reset[0].header.sequenceNumber == serverData[0].header.sequenceNumber + 5)

        let clientResponse = await outboundSegments(from: client) {
            await client.receive(reset[0].header, payload: reset[0].payload)
        }
        #expect(clientResponse.isEmpty)
        #expect(await client.state == .closed)
    }

    @Test func `abort() while syn-received emits a RST at ISS+1, the sequence number the peer's own SYN-ACK would have carried`() async throws {
        // The state where `sendNext` is still `nil` — the guard-interaction
        // case a naive `sendNext!` would have trapped on, and where an
        // arbitrary fallback would emit a sequence number no peer accepts.
        let connection = TCPConnection(localISS: .init(1000))
        var syn = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(500), acknowledgmentNumber: .init(0))
        syn.flags = [.syn]
        let synAck = await outboundSegments(from: connection) {
            await connection.receive(syn, payload: [])
        }
        #expect(synAck.count == 1)
        #expect(await connection.state == .synReceived)

        let reset = await outboundSegments(from: connection) {
            await connection.abort()
        }
        #expect(reset.count == 1)
        #expect(reset[0].header.flags == [.rst])
        // Our SYN occupied `localISS` itself, so SND.NXT is `localISS + 1`.
        #expect(reset[0].header.sequenceNumber == TCPSequenceNumber(1001))
        #expect(reset[0].header.sourcePort == 80)
        #expect(reset[0].header.destinationPort == 5000)
        #expect(await connection.state == .closed)
    }

    @Test func `abort() while listen or closed emits no RST, since there is no peer to reset`() async throws {
        // RFC 793 §3.8's ABORT in LISTEN: "delete the TCB, enter CLOSED", with
        // no reset sent — there is no connection, and `localPort`/`remotePort`
        // are still 0, so any segment built here would be addressed to nobody.
        let listening = TCPConnection(localISS: .init(1000))
        let fromListen = await outboundSegments(from: listening) {
            await listening.abort()
        }
        #expect(fromListen.isEmpty)
        #expect(await listening.state == .closed)

        // And idempotent from `.closed`: a second abort is a no-op, not a
        // second reset (nor a trap on the already-finished inbound stream).
        let fromClosed = await outboundSegments(from: listening) {
            await listening.abort()
        }
        #expect(fromClosed.isEmpty)
        #expect(await listening.state == .closed)
    }

    @Test func `abort() while time-wait closes immediately without emitting a RST`() async throws {
        // Both FINs have been sent and acknowledged by TIME-WAIT, so RFC 793
        // §3.8 sends no reset there ("respond with ok and delete the TCB") —
        // the peer already knows the connection is over.
        let connection = try await establishedConnection(timeWaitDuration: .seconds(240))
        await outboundSegments(from: connection) {
            await connection.close()
        }
        var ackOfFin = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1002))
        ackOfFin.flags = [.ack]
        await outboundSegments(from: connection) {
            await connection.receive(ackOfFin, payload: [])
        }
        var peerFin = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1002))
        peerFin.flags = [.fin, .ack]
        await outboundSegments(from: connection) {
            await connection.receive(peerFin, payload: [])
        }
        #expect(await connection.state == .timeWait)

        let reset = await outboundSegments(from: connection) {
            await connection.abort()
        }
        #expect(reset.isEmpty)
        #expect(await connection.state == .closed)

        // The 2*MSL countdown is disarmed, not left to fire against a
        // connection that is already closed.
        let afterClosed = await outboundSegments(from: connection) {
            await connection.advanceTime(by: .seconds(600))
        }
        #expect(afterClosed.isEmpty)
        #expect(await connection.state == .closed)
    }
}

/// Wires two real `TCPConnection`s together through a full handshake, so a
/// segment one of them produces can be fed to the other exactly as it would be
/// on the wire. Mirrors `LoopbackIntegrationTests.swift`'s helper of the same
/// name, duplicated here (rather than shared) since that one is `private` to
/// its own file, matching this file's existing precedent for
/// `establishedConnection`.
private func connectedPair() async throws -> (client: TCPConnection, server: TCPConnection) {
    let client = TCPConnection(localISS: TCPSequenceNumber(1_000))
    let server = TCPConnection(localISS: TCPSequenceNumber(9_000_000))

    let syn = await client.openActively(localPort: 50_000, remotePort: 80)
    let synAck = await outboundSegments(from: server) {
        await server.receive(syn, payload: [])
    }
    let finalAck = await outboundSegments(from: client) {
        await client.receive(synAck[0].header, payload: [])
    }
    await outboundSegments(from: server) {
        await server.receive(finalAck[0].header, payload: [])
    }
    #expect(await client.state == .established)
    #expect(await server.state == .established)
    return (client, server)
}

/// Drives a `TCPConnection` through a full handshake for tests that need an
/// established connection as their starting point, consuming everything that
/// handshake puts on `outboundPackets` so each test starts with an empty
/// stream. Mirrors `TCPConnectionRetransmissionTests.swift`'s private helper
/// of the same name/shape, duplicated here (rather than shared) since each
/// test file's helper is `private` to that file.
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
