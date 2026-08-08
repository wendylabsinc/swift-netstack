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
    window: UInt16 = 65535,
    payload: [UInt8] = []
) -> [UInt8] {
    var header = TCPHeader(
        sourcePort: sourcePort,
        destinationPort: destinationPort,
        sequenceNumber: TCPSequenceNumber(sequenceNumber),
        acknowledgmentNumber: TCPSequenceNumber(acknowledgmentNumber)
    )
    header.flags = flags
    header.window = window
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

/// Verifies a full IP+TCP packet's *TCP* checksum against the RFC 793 §3.1
/// pseudo-header, independently of the stack's own (private) verifier — the
/// only way to prove from outside that a packet `IPStack` produced is
/// genuinely wire-valid and not merely well-shaped. `IPv4Header.parse`
/// already covers the IP header's own checksum.
private func tcpChecksumIsValid(_ packet: [UInt8]) -> Bool {
    let segment = Array(packet.dropFirst(20))
    var sum: UInt32 = 0
    sum += UInt32(packet[12]) << 8 | UInt32(packet[13])
    sum += UInt32(packet[14]) << 8 | UInt32(packet[15])
    sum += UInt32(packet[16]) << 8 | UInt32(packet[17])
    sum += UInt32(packet[18]) << 8 | UInt32(packet[19])
    sum += 6  // zero byte + protocol number
    sum += UInt32(segment.count)

    var i = 0
    while i + 1 < segment.count {
        sum += UInt32(segment[i]) << 8 | UInt32(segment[i + 1])
        i += 2
    }
    if i < segment.count {
        sum += UInt32(segment[i]) << 8
    }
    while sum > 0xFFFF {
        sum = (sum & 0xFFFF) + (sum >> 16)
    }
    return sum == 0xFFFF
}

/// Drives `stack` through a full inbound handshake from
/// `10.0.0.1:5000` to `10.0.0.2:80`, returning this side's chosen ISS.
private func completeInboundHandshake(on stack: IPStack) async throws -> TCPSequenceNumber {
    let synPacket = makeTCPPacket(
        sourceAddress: (10, 0, 0, 1), sourcePort: 5000,
        destinationAddress: (10, 0, 0, 2), destinationPort: 80,
        sequenceNumber: 500, acknowledgmentNumber: 0, flags: [.syn]
    )
    let synResponses = await outboundPackets(from: stack) { await stack.receive(synPacket) }
    let synAck = try Array(synResponses[0].dropFirst(20)).withSpan { span in try TCPHeader.parse(span) }
    let iss = synAck.sequenceNumber

    let ackPacket = makeTCPPacket(
        sourceAddress: (10, 0, 0, 1), sourcePort: 5000,
        destinationAddress: (10, 0, 0, 2), destinationPort: 80,
        sequenceNumber: 501, acknowledgmentNumber: (iss + 1).rawValue, flags: [.ack]
    )
    await outboundPackets(from: stack) { await stack.receive(ackPacket) }
    return iss
}

/// The payload bytes of a full IP+TCP packet, sliced past both headers.
private func tcpPayload(of packet: [UInt8]) -> [UInt8] {
    let segment = Array(packet.dropFirst(20))
    let headerLength = Int(segment[12] >> 4) * 4
    return headerLength < segment.count ? Array(segment[headerLength...]) : []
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
        /// What the handler was actually told about the connection it was
        /// handed — `TCPConnection` has no IP identity of its own, so the
        /// destination 4-tuple the SYN was addressed to can only reach a
        /// caller through this handler's parameters.
        struct NewConnection: Sendable {
            var destinationAddress: (UInt8, UInt8, UInt8, UInt8)
            var destinationPort: UInt16
        }
        let recorder = CallRecorder<NewConnection>()
        await stack.onNewTCPConnection { _, destinationAddress, destinationPort in
            await recorder.record(
                NewConnection(destinationAddress: destinationAddress, destinationPort: destinationPort)
            )
        }

        let packet = makeTCPPacket(
            sourceAddress: (10, 0, 0, 1), sourcePort: 5000,
            destinationAddress: (10, 0, 0, 2), destinationPort: 80,
            sequenceNumber: 500, acknowledgmentNumber: 0, flags: [.syn]
        )

        let responses = await outboundPackets(from: stack) { await stack.receive(packet) }

        #expect(await recorder.count == 1)

        // The 4-tuple half a relay policy actually needs: the mesh VIP and
        // service port the inbound SYN was addressed *to*, not the source
        // (which is this connection's own local identity).
        let observed = await recorder.values[0]
        #expect(observed.destinationAddress == (10, 0, 0, 2))
        #expect(observed.destinationPort == 80)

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
        await stack.onNewTCPConnection { connection, _, _ in await recorder.record(connection) }

        let synPacket = makeTCPPacket(
            sourceAddress: (10, 0, 0, 1), sourcePort: 5000,
            destinationAddress: (10, 0, 0, 2), destinationPort: 80,
            sequenceNumber: 500, acknowledgmentNumber: 0, flags: [.syn]
        )
        let synResponses = await outboundPackets(from: stack) { await stack.receive(synPacket) }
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
        let ackResponses = await outboundPackets(from: stack) { await stack.receive(ackPacket) }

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

        let responses = await outboundPackets(from: stack) { await stack.receive(packet) }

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
        // corrupted segment is delivered onto `TCPConnection.inbound` as valid stream
        // bytes, and a bit flip in a SEQ field is enough to trip RFC 793
        // §3.9's acceptability test on an otherwise healthy connection.
        let stack = IPStack()
        let recorder = CallRecorder<Int>()
        await stack.onNewTCPConnection { _, _, _ in await recorder.record(1) }

        var packet = makeTCPPacket(
            sourceAddress: (10, 0, 0, 1), sourcePort: 5000,
            destinationAddress: (10, 0, 0, 2), destinationPort: 80,
            sequenceNumber: 500, acknowledgmentNumber: 0, flags: [.syn]
        )
        packet[20 + 16] ^= 0xFF  // the TCP checksum field's high byte

        let responses = await outboundPackets(from: stack) { await stack.receive(packet) }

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

        await stack.receive(packet)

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

        await stack.receive(packet)

        #expect(await recorder.count == 1)
        #expect(await recorder.values[0] == [0xDE, 0xAD, 0xBE, 0xEF])
    }

    @Test func `a write on a connection IPStack created produces a real serialized IP+TCP data packet`() async throws {
        // Before this, `IPStack` could accept, buffer and ACK inbound data
        // but could not send a single byte of application data: `write()`'s
        // `[TCPOutboundSegment]` had no path to an IP packet at all, and
        // `sendUDP` was the only outbound builder in the type.
        let stack = IPStack()
        let recorder = CallRecorder<TCPConnection>()
        await stack.onNewTCPConnection { connection, _, _ in await recorder.record(connection) }

        let iss = try await completeInboundHandshake(on: stack)
        let connection = await recorder.values[0]
        #expect(await connection.state == .established)

        let packets = await outboundPackets(from: stack) {
            await stack.sendTCP([0xC0, 0xFF, 0xEE], on: connection)
        }
        #expect(packets.count == 1)

        // A full, valid IPv4 packet: `parse` validates the header checksum.
        let ip = try packets[0].withSpan { span in try IPv4Header.parse(span) }
        #expect(ip.protocolNumber == 6)
        #expect(ip.sourceAddress == (10, 0, 0, 2))  // us
        #expect(ip.destinationAddress == (10, 0, 0, 1))  // the peer
        #expect(Int(ip.totalLength) == packets[0].count)

        // ...carrying a valid TCP segment, addressed and sequenced correctly.
        let tcp = try Array(packets[0].dropFirst(20)).withSpan { span in try TCPHeader.parse(span) }
        #expect(tcp.sourcePort == 80)
        #expect(tcp.destinationPort == 5000)
        #expect(tcp.flags.contains(.ack))
        #expect(tcp.sequenceNumber == iss + 1)
        #expect(tcp.acknowledgmentNumber == TCPSequenceNumber(501))
        #expect(tcpPayload(of: packets[0]) == [0xC0, 0xFF, 0xEE])

        // ...with a genuinely correct TCP checksum over the pseudo-header,
        // which is the part only `IPStack` has the addresses to compute.
        #expect(tcpChecksumIsValid(packets[0]))
    }

    @Test func `a retransmission triggered by an inbound segment actually leaves the stack`() async throws {
        // `handleInboundTCP` used to wrap only `receive`'s control-segment
        // return value, never calling `drainPendingOutbound()` -- so every
        // fast retransmit, RTO retransmit and window-reopened flush
        // generated as a side effect of an inbound ACK was stranded inside
        // the connection forever.
        let stack = IPStack()
        let recorder = CallRecorder<TCPConnection>()
        await stack.onNewTCPConnection { connection, _, _ in await recorder.record(connection) }

        let iss = try await completeInboundHandshake(on: stack)
        let connection = await recorder.values[0]
        await outboundPackets(from: stack) {
            await stack.sendTCP([0x01, 0x02, 0x03], on: connection)
        }

        // Three duplicate ACKs, none of them advancing SND.UNA: RFC 5681
        // §3.2's fast-retransmit trigger fires on the third.
        var retransmitted: [[UInt8]] = []
        for _ in 0..<3 {
            let dupAck = makeTCPPacket(
                sourceAddress: (10, 0, 0, 1), sourcePort: 5000,
                destinationAddress: (10, 0, 0, 2), destinationPort: 80,
                sequenceNumber: 501, acknowledgmentNumber: (iss + 1).rawValue, flags: [.ack]
            )
            retransmitted += await outboundPackets(from: stack) { await stack.receive(dupAck) }
        }

        #expect(retransmitted.count == 1)
        #expect(tcpPayload(of: retransmitted[0]) == [0x01, 0x02, 0x03])
        #expect(tcpChecksumIsValid(retransmitted[0]))

        // And the RTO path reaches the wire too, via the timer hook.
        let onTimeout = await outboundPackets(from: stack) {
            await stack.advanceTime(by: .seconds(5), on: connection)
        }
        #expect(onTimeout.count == 1)
        #expect(tcpPayload(of: onTimeout[0]) == [0x01, 0x02, 0x03])
    }

    @Test func `a malformed truncated packet is silently dropped without throwing or firing any handler`() async throws {
        let stack = IPStack()
        let tcpRecorder = CallRecorder<Int>()
        let udpRecorder = CallRecorder<Int>()
        await stack.onNewTCPConnection { _, _, _ in await tcpRecorder.record(1) }
        await stack.onNewUDPDatagram { _, _, _, _, _ in await udpRecorder.record(1) }

        let garbage: [UInt8] = [0xFF, 0x00, 0x12, 0x34, 0x56]  // 5 bytes: shorter than a minimal 20-byte IPv4 header

        let responses = await outboundPackets(from: stack) { await stack.receive(garbage) }

        #expect(responses.isEmpty)
        #expect(await tcpRecorder.count == 0)
        #expect(await udpRecorder.count == 0)
    }

    @Test func `every connection's SYN-ACK arrives on the stack's one aggregate outboundPackets stream`() async throws {
        // The point of Task 15. Before it, each action returned only the
        // packets *it* produced, so nothing ever proved that a connection's
        // output reaches a caller through `IPStack` itself rather than through
        // a per-action side channel -- and there was no single stream a
        // packet-tunnel provider could bridge to `packetFlow.writePackets`.
        // Two simultaneous connections make the aggregation claim real: both
        // peers' replies come off the one stream, each still addressed to its
        // own peer.
        let stack = IPStack()

        let firstSYN = makeTCPPacket(
            sourceAddress: (10, 0, 0, 1), sourcePort: 5000,
            destinationAddress: (10, 0, 0, 2), destinationPort: 80,
            sequenceNumber: 500, acknowledgmentNumber: 0, flags: [.syn]
        )
        let secondSYN = makeTCPPacket(
            sourceAddress: (10, 0, 0, 7), sourcePort: 6000,
            destinationAddress: (10, 0, 0, 2), destinationPort: 443,
            sequenceNumber: 900, acknowledgmentNumber: 0, flags: [.syn]
        )

        let replies = await outboundPackets(from: stack) {
            await stack.receive(firstSYN)
            await stack.receive(secondSYN)
        }
        #expect(replies.count == 2)

        // Each connection's bridge preserves its own ordering, and the two
        // connections' packets stay distinguishable by their addressing.
        for reply in replies {
            let ip = try reply.withSpan { span in try IPv4Header.parse(span) }
            let tcp = try Array(reply.dropFirst(20)).withSpan { span in try TCPHeader.parse(span) }
            #expect(ip.sourceAddress == (10, 0, 0, 2))
            #expect(tcp.flags == [.syn, .ack])
            #expect(tcpChecksumIsValid(reply))

            switch tcp.sourcePort {
            case 80:
                #expect(ip.destinationAddress == (10, 0, 0, 1))
                #expect(tcp.destinationPort == 5000)
                #expect(tcp.acknowledgmentNumber == TCPSequenceNumber(501))
            case 443:
                #expect(ip.destinationAddress == (10, 0, 0, 7))
                #expect(tcp.destinationPort == 6000)
                #expect(tcp.acknowledgmentNumber == TCPSequenceNumber(901))
            default:
                Issue.record("unexpected source port \(tcp.sourcePort) on an aggregate outbound packet")
            }
        }
    }

    @Test func `a segment produced by driving a connection directly still reaches the aggregate stream`() async throws {
        // The bridge drains each connection *continuously*, not once per
        // `IPStack` action, so output a caller provokes by reaching past this
        // stack to the `TCPConnection` it was handed still gets serialized and
        // delivered. The old pull-drain could only ever return what the action
        // it was called from produced.
        let stack = IPStack()
        let recorder = CallRecorder<TCPConnection>()
        await stack.onNewTCPConnection { connection, _, _ in await recorder.record(connection) }

        let iss = try await completeInboundHandshake(on: stack)
        let connection = await recorder.values[0]

        let packets = await outboundPackets(from: stack) {
            await connection.write([0xAB, 0xCD])
        }

        #expect(packets.count == 1)
        let ip = try packets[0].withSpan { span in try IPv4Header.parse(span) }
        #expect(ip.sourceAddress == (10, 0, 0, 2))
        #expect(ip.destinationAddress == (10, 0, 0, 1))
        let tcp = try Array(packets[0].dropFirst(20)).withSpan { span in try TCPHeader.parse(span) }
        #expect(tcp.sequenceNumber == iss + 1)
        #expect(tcpPayload(of: packets[0]) == [0xAB, 0xCD])
        #expect(tcpChecksumIsValid(packets[0]))
    }
}
