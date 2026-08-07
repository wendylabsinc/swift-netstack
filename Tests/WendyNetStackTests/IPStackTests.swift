import Testing
@testable import WendyNetStack

/// Builds a full IP+TCP packet from convenience parameters, using the real
/// `IPv4Header`/`TCPHeader` serializers (not hand-rolled bytes), so these
/// tests exercise `IPStack.receive` against exactly the wire format it will
/// see in production.
private func makeTCPPacket(
    sourceAddress: (UInt8, UInt8, UInt8, UInt8),
    sourcePort: UInt16,
    destinationAddress: (UInt8, UInt8, UInt8, UInt8),
    destinationPort: UInt16,
    sequenceNumber: UInt32,
    acknowledgmentNumber: UInt32,
    flags: TCPFlags,
    payload: [UInt8] = []
) -> [UInt8] {
    var header = TCPHeader(
        sourcePort: sourcePort,
        destinationPort: destinationPort,
        sequenceNumber: TCPSequenceNumber(sequenceNumber),
        acknowledgmentNumber: TCPSequenceNumber(acknowledgmentNumber)
    )
    header.flags = flags
    let tcpBytes = header.serialize(payload: payload, sourceAddress: sourceAddress, destinationAddress: destinationAddress)
    let ipHeader = IPv4Header(totalLength: UInt16(20 + tcpBytes.count), ttl: 64, protocolNumber: 6, sourceAddress: sourceAddress, destinationAddress: destinationAddress)
    return ipHeader.serialize(payloadLength: tcpBytes.count) + tcpBytes
}

/// Same idea as `makeTCPPacket`, for UDP.
private func makeUDPPacket(
    sourceAddress: (UInt8, UInt8, UInt8, UInt8),
    sourcePort: UInt16,
    destinationAddress: (UInt8, UInt8, UInt8, UInt8),
    destinationPort: UInt16,
    payload: [UInt8]
) -> [UInt8] {
    let udpBytes = UDPHeader.buildSegment(
        sourcePort: sourcePort, destinationPort: destinationPort, payload: payload,
        sourceAddress: sourceAddress, destinationAddress: destinationAddress
    )
    let ipHeader = IPv4Header(totalLength: UInt16(20 + udpBytes.count), ttl: 64, protocolNumber: 17, sourceAddress: sourceAddress, destinationAddress: destinationAddress)
    return ipHeader.serialize(payloadLength: udpBytes.count) + udpBytes
}

/// A tiny actor used purely as a thread-safe recorder for handler
/// invocations, since `IPStack`'s handlers are `async` and may be called
/// from actor-isolated contexts.
private actor CallRecorder<Value: Sendable> {
    private(set) var values: [Value] = []

    func record(_ value: Value) {
        values.append(value)
    }

    var count: Int { values.count }
}

@Suite struct `ip stack` {
    @Test func `inbound SYN to an unseen four-tuple creates a connection and fires onNewTCPConnection`() async throws {
        let stack = IPStack()
        let recorder = CallRecorder<Int>()
        await stack.onNewTCPConnection { _ in await recorder.record(1) }

        let packet = makeTCPPacket(
            sourceAddress: (10, 0, 0, 1), sourcePort: 5000,
            destinationAddress: (10, 0, 0, 2), destinationPort: 80,
            sequenceNumber: 500, acknowledgmentNumber: 0, flags: [.syn]
        )

        let responses = await stack.receive(packet)

        #expect(await recorder.count == 1)
        #expect(responses.count == 1)

        // The response should be a full IP+TCP SYN-ACK packet, addresses
        // swapped relative to the inbound packet.
        let replyIP = try responses[0].withSpan { span in try IPv4Header.parse(span) }
        #expect(replyIP.sourceAddress == (10, 0, 0, 2))
        #expect(replyIP.destinationAddress == (10, 0, 0, 1))
        #expect(replyIP.protocolNumber == 6)

        let replyTCPBytes = Array(responses[0].dropFirst(20))
        let replyTCP = try replyTCPBytes.withSpan { span in try TCPHeader.parse(span) }
        #expect(replyTCP.flags == [.syn, .ack])
        #expect(replyTCP.sourcePort == 80)
        #expect(replyTCP.destinationPort == 5000)
        #expect(replyTCP.acknowledgmentNumber == TCPSequenceNumber(501))
    }

    @Test func `a following segment for the same four-tuple dispatches to the existing connection, not a new one`() async throws {
        let stack = IPStack()
        let recorder = CallRecorder<TCPConnection>()
        await stack.onNewTCPConnection { connection in await recorder.record(connection) }

        let synPacket = makeTCPPacket(
            sourceAddress: (10, 0, 0, 1), sourcePort: 5000,
            destinationAddress: (10, 0, 0, 2), destinationPort: 80,
            sequenceNumber: 500, acknowledgmentNumber: 0, flags: [.syn]
        )
        let synResponses = await stack.receive(synPacket)
        #expect(await recorder.count == 1)
        #expect(synResponses.count == 1)

        // Learn the SYN-ACK's own sequence number (this side's ISS, chosen
        // internally by IPStack) so the follow-up ACK can correctly complete
        // the handshake.
        let synAckTCP = try Array(synResponses[0].dropFirst(20)).withSpan { span in try TCPHeader.parse(span) }
        let iss = synAckTCP.sequenceNumber

        let ackPacket = makeTCPPacket(
            sourceAddress: (10, 0, 0, 1), sourcePort: 5000,
            destinationAddress: (10, 0, 0, 2), destinationPort: 80,
            sequenceNumber: 501, acknowledgmentNumber: (iss + 1).rawValue, flags: [.ack]
        )
        let ackResponses = await stack.receive(ackPacket)

        // The handler must not have fired again for the second packet: it
        // was dispatched to the already-existing connection.
        #expect(await recorder.count == 1)
        #expect(ackResponses.isEmpty)  // a bare ACK completing the handshake needs no response

        // Strongest proof of same-instance dispatch: the very `TCPConnection`
        // captured from the first (and only) `onNewTCPConnection` call has
        // actually progressed to `.established`, which only happens if the
        // second packet's ACK was fed to that exact actor.
        let capturedConnection = await recorder.values[0]
        #expect(await capturedConnection.state == .established)
    }

    @Test func `inbound UDP datagram fires onNewUDPDatagram with correctly parsed payload and all four addresses-ports`() async throws {
        let stack = IPStack()
        struct UDPCall: Sendable {
            var payload: [UInt8]
            var sourceAddress: (UInt8, UInt8, UInt8, UInt8)
            var sourcePort: UInt16
            var destinationAddress: (UInt8, UInt8, UInt8, UInt8)
            var destinationPort: UInt16
        }
        let recorder = CallRecorder<UDPCall>()
        await stack.onNewUDPDatagram { payload, sourceAddress, sourcePort, destinationAddress, destinationPort in
            await recorder.record(
                UDPCall(
                    payload: payload, sourceAddress: sourceAddress, sourcePort: sourcePort,
                    destinationAddress: destinationAddress, destinationPort: destinationPort
                )
            )
        }

        let packet = makeUDPPacket(
            sourceAddress: (10, 0, 0, 5), sourcePort: 12345,
            destinationAddress: (10, 0, 0, 9), destinationPort: 53,
            payload: [0xDE, 0xAD, 0xBE, 0xEF]
        )

        let responses = await stack.receive(packet)

        #expect(responses.isEmpty)
        #expect(await recorder.count == 1)
        let call = await recorder.values[0]
        #expect(call.payload == [0xDE, 0xAD, 0xBE, 0xEF])
        #expect(call.sourceAddress == (10, 0, 0, 5))
        #expect(call.sourcePort == 12345)
        #expect(call.destinationAddress == (10, 0, 0, 9))
        #expect(call.destinationPort == 53)
    }

    @Test func `a TCP segment whose checksum does not validate is dropped`() async throws {
        // `TCPHeader.parse` reads the checksum without validating it --
        // validation needs the pseudo-header's source/destination addresses,
        // which aren't part of the TCP bytes. `IPStack` is the layer that
        // has them, so it's the layer that has to check: without this, a
        // corrupted segment is delivered into `readQueue` as valid stream
        // bytes, and a bit flip in a SEQ field is enough to trip RFC 793
        // §3.9's acceptability test on an otherwise healthy connection.
        let stack = IPStack()
        let recorder = CallRecorder<Int>()
        await stack.onNewTCPConnection { _ in await recorder.record(1) }

        var packet = makeTCPPacket(
            sourceAddress: (10, 0, 0, 1), sourcePort: 5000,
            destinationAddress: (10, 0, 0, 2), destinationPort: 80,
            sequenceNumber: 500, acknowledgmentNumber: 0, flags: [.syn]
        )
        packet[20 + 16] ^= 0xFF  // the TCP checksum field's high byte

        let responses = await stack.receive(packet)

        #expect(responses.isEmpty)
        #expect(await recorder.count == 0)
    }

    @Test func `a UDP datagram whose checksum does not validate is dropped`() async throws {
        let stack = IPStack()
        let recorder = CallRecorder<Int>()
        await stack.onNewUDPDatagram { _, _, _, _, _ in await recorder.record(1) }

        var packet = makeUDPPacket(
            sourceAddress: (10, 0, 0, 5), sourcePort: 12345,
            destinationAddress: (10, 0, 0, 9), destinationPort: 53,
            payload: [0xDE, 0xAD, 0xBE, 0xEF]
        )
        packet[20 + 8] ^= 0xFF  // corrupt the payload, leaving the checksum stale

        _ = await stack.receive(packet)

        #expect(await recorder.count == 0)
    }

    @Test func `a UDP datagram with a zero checksum is accepted, per RFC 768`() async throws {
        // RFC 768: a `0` checksum field means "no checksum was computed",
        // not "the checksum is zero" -- a sender that opts out must not have
        // its datagrams dropped as corrupt. (A genuinely computed zero is
        // transmitted as all-ones instead, which is why `0` is free to carry
        // this meaning.)
        let stack = IPStack()
        let recorder = CallRecorder<[UInt8]>()
        await stack.onNewUDPDatagram { payload, _, _, _, _ in await recorder.record(payload) }

        var packet = makeUDPPacket(
            sourceAddress: (10, 0, 0, 5), sourcePort: 12345,
            destinationAddress: (10, 0, 0, 9), destinationPort: 53,
            payload: [0xDE, 0xAD, 0xBE, 0xEF]
        )
        packet[20 + 6] = 0
        packet[20 + 7] = 0

        _ = await stack.receive(packet)

        #expect(await recorder.count == 1)
        #expect(await recorder.values[0] == [0xDE, 0xAD, 0xBE, 0xEF])
    }

    @Test func `a malformed truncated packet is silently dropped without throwing or firing any handler`() async throws {
        let stack = IPStack()
        let tcpRecorder = CallRecorder<Int>()
        let udpRecorder = CallRecorder<Int>()
        await stack.onNewTCPConnection { _ in await tcpRecorder.record(1) }
        await stack.onNewUDPDatagram { _, _, _, _, _ in await udpRecorder.record(1) }

        let garbage: [UInt8] = [0xFF, 0x00, 0x12, 0x34, 0x56]  // 5 bytes: shorter than a minimal 20-byte IPv4 header

        let responses = await stack.receive(garbage)

        #expect(responses.isEmpty)
        #expect(await tcpRecorder.count == 0)
        #expect(await udpRecorder.count == 0)
    }
}
