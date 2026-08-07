import Testing
@testable import WendyNetStack

@Suite struct `tcp connection handshake` {
    @Test func `responds to an inbound SYN with SYN-ACK and moves to syn-received`() async {
        let connection = TCPConnection(localISS: .init(1000))
        #expect(await connection.state == .listen)

        var syn = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(500), acknowledgmentNumber: .init(0))
        syn.flags = [.syn]
        let response = await outboundSegments(from: connection) {
            await connection.receive(syn, payload: [])
        }

        #expect(await connection.state == .synReceived)
        #expect(response.count == 1)
        #expect(response[0].header.flags == [.syn, .ack])
        #expect(response[0].header.sequenceNumber == TCPSequenceNumber(1000))
        #expect(response[0].header.acknowledgmentNumber == TCPSequenceNumber(501))
    }

    @Test func `completes the handshake on receiving the final ack`() async {
        let connection = TCPConnection(localISS: .init(1000))
        var syn = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(500), acknowledgmentNumber: .init(0))
        syn.flags = [.syn]
        await outboundSegments(from: connection) {
            await connection.receive(syn, payload: [])
        }

        var ack = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1001))
        ack.flags = [.ack]
        let response = await outboundSegments(from: connection) {
            await connection.receive(ack, payload: [])
        }

        #expect(await connection.state == .established)
        #expect(response.isEmpty)  // a bare ACK completing the handshake needs no response
    }

    @Test func `ignores a duplicate SYN retransmission while in syn-received without re-incrementing sequence state`() async {
        let connection = TCPConnection(localISS: .init(1000))
        var syn = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(500), acknowledgmentNumber: .init(0))
        syn.flags = [.syn]
        await outboundSegments(from: connection) {
            await connection.receive(syn, payload: [])
        }

        let secondResponse = await outboundSegments(from: connection) {
            await connection.receive(syn, payload: [])  // retransmitted SYN
        }

        #expect(await connection.state == .synReceived)
        #expect(secondResponse.count == 1)
        #expect(secondResponse[0].header.sequenceNumber == TCPSequenceNumber(1000))  // same ISS, not re-randomized
    }

    @Test func `every sequence-consuming handshake segment advertises a real receive window`() async {
        // Task 12's `advertisedWindow` fix covered the data/ack/fin
        // builders; the three handshake builders were left at
        // `TCPHeader`'s default `window = 0`. The SYN-ACK is the worst of
        // them: a real client sets SND.WND from it, so a zero there blocks
        // the client from sending until it burns a zero-window-probe
        // timeout. (The RST built by `receiveWhileSynReceived` is the one
        // outbound segment that legitimately needs no window.)
        let server = TCPConnection(localISS: .init(9000))
        let client = TCPConnection(localISS: .init(1000))

        let syn = await client.openActively(localPort: 50_000, remotePort: 80)
        #expect(syn.window == 65535)

        let synAck = await outboundSegments(from: server) {
            await server.receive(syn, payload: [])
        }
        #expect(synAck.count == 1)
        #expect(synAck[0].header.window == 65535)

        let finalAck = await outboundSegments(from: client) {
            await client.receive(synAck[0].header, payload: [])
        }
        #expect(finalAck.count == 1)
        #expect(finalAck[0].header.window == 65535)
    }

    @Test func `both handshake completions record the peer's advertised window rather than the generous default`() async {
        // `receiverWindow` used to stay at its `UInt16.max` "deliberately
        // generous" default until the first established-state ACK, so a
        // peer advertising a small window during the handshake would be
        // sent the whole initial congestion window before this side ever
        // learned better.

        // Passive side (SYN-RECEIVED): learned from the final ACK.
        let server = TCPConnection(localISS: .init(1000))
        var syn = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(500), acknowledgmentNumber: .init(0))
        syn.flags = [.syn]
        await outboundSegments(from: server) {
            await server.receive(syn, payload: [])
        }
        var finalAck = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1001))
        finalAck.flags = [.ack]
        finalAck.window = 4096
        await outboundSegments(from: server) {
            await server.receive(finalAck, payload: [])
        }
        #expect(await server.debugEffectiveReceiverWindow == 4096)

        // Active side (SYN-SENT): learned from the SYN-ACK.
        let client = TCPConnection(localISS: .init(2000))
        _ = await client.openActively(localPort: 50_000, remotePort: 80)
        var synAck = TCPHeader(sourcePort: 80, destinationPort: 50_000, sequenceNumber: .init(7000), acknowledgmentNumber: .init(2001))
        synAck.flags = [.syn, .ack]
        synAck.window = 4096
        await outboundSegments(from: client) {
            await client.receive(synAck, payload: [])
        }
        #expect(await client.debugEffectiveReceiverWindow == 4096)
    }

    @Test func `rejects an ack with the wrong acknowledgment number during syn-received with a reset`() async {
        let connection = TCPConnection(localISS: .init(1000))
        var syn = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(500), acknowledgmentNumber: .init(0))
        syn.flags = [.syn]
        await outboundSegments(from: connection) {
            await connection.receive(syn, payload: [])
        }

        var badAck = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(9999))
        badAck.flags = [.ack]
        let response = await outboundSegments(from: connection) {
            await connection.receive(badAck, payload: [])
        }

        #expect(response.contains { $0.header.flags.contains(.rst) })
    }
}
