import Testing
@testable import WendyNetStack

@Suite struct `tcp connection handshake` {
    @Test func `responds to an inbound SYN with SYN-ACK and moves to syn-received`() async {
        let connection = TCPConnection(localISS: .init(1000))
        #expect(await connection.state == .listen)

        var syn = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(500), acknowledgmentNumber: .init(0))
        syn.flags = [.syn]
        let response = await connection.receive(syn, payload: [])

        #expect(await connection.state == .synReceived)
        #expect(response.count == 1)
        #expect(response[0].flags == [.syn, .ack])
        #expect(response[0].sequenceNumber == TCPSequenceNumber(1000))
        #expect(response[0].acknowledgmentNumber == TCPSequenceNumber(501))
    }

    @Test func `completes the handshake on receiving the final ack`() async {
        let connection = TCPConnection(localISS: .init(1000))
        var syn = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(500), acknowledgmentNumber: .init(0))
        syn.flags = [.syn]
        _ = await connection.receive(syn, payload: [])

        var ack = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1001))
        ack.flags = [.ack]
        let response = await connection.receive(ack, payload: [])

        #expect(await connection.state == .established)
        #expect(response.isEmpty)  // a bare ACK completing the handshake needs no response
    }

    @Test func `ignores a duplicate SYN retransmission while in syn-received without re-incrementing sequence state`() async {
        let connection = TCPConnection(localISS: .init(1000))
        var syn = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(500), acknowledgmentNumber: .init(0))
        syn.flags = [.syn]
        _ = await connection.receive(syn, payload: [])
        let secondResponse = await connection.receive(syn, payload: [])  // retransmitted SYN

        #expect(await connection.state == .synReceived)
        #expect(secondResponse.count == 1)
        #expect(secondResponse[0].sequenceNumber == TCPSequenceNumber(1000))  // same ISS, not re-randomized
    }

    @Test func `rejects an ack with the wrong acknowledgment number during syn-received with a reset`() async {
        let connection = TCPConnection(localISS: .init(1000))
        var syn = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(500), acknowledgmentNumber: .init(0))
        syn.flags = [.syn]
        _ = await connection.receive(syn, payload: [])

        var badAck = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(9999))
        badAck.flags = [.ack]
        let response = await connection.receive(badAck, payload: [])

        #expect(response.contains { $0.flags.contains(.rst) })
    }
}
