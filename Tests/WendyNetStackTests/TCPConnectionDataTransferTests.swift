import Testing
@testable import WendyNetStack

@Suite struct `tcp connection data transfer` {
    @Test func `delivers in-order data and generates an ack`() async throws {
        let connection = try await establishedConnection()

        var data = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1001))
        data.flags = [.ack]
        await connection.receive(data, payload: [0x01, 0x02, 0x03])
        let response = await collectExactly(1, from: connection.outboundPackets)

        let read = await connection.read()
        #expect(read == [0x01, 0x02, 0x03])
        #expect(response.contains { $0.header.flags.contains(.ack) && $0.header.acknowledgmentNumber == TCPSequenceNumber(504) })
    }

    @Test func `buffers an out-of-order segment and generates a duplicate ack instead of delivering it`() async throws {
        let connection = try await establishedConnection()

        var outOfOrder = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(510), acknowledgmentNumber: .init(1001))
        outOfOrder.flags = [.ack]
        await connection.receive(outOfOrder, payload: [0xAA, 0xBB])
        let response = await collectExactly(1, from: connection.outboundPackets)

        let read = await connection.read()
        #expect(read == nil || read?.isEmpty == true)
        #expect(response.contains { $0.header.acknowledgmentNumber == TCPSequenceNumber(501) })  // still expecting 501, not 512
    }

    @Test func `delivers buffered out-of-order data in order once the gap is filled`() async throws {
        let connection = try await establishedConnection()

        var outOfOrder = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(504), acknowledgmentNumber: .init(1001))
        outOfOrder.flags = [.ack]
        await connection.receive(outOfOrder, payload: [0xAA, 0xBB, 0xCC])

        var gapFiller = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1001))
        gapFiller.flags = [.ack]
        await connection.receive(gapFiller, payload: [0x01, 0x02, 0x03])

        let read = await connection.read()
        #expect(read == [0x01, 0x02, 0x03, 0xAA, 0xBB, 0xCC])
    }

    // Not in the brief's required test list: a segment that overlaps
    // *entirely* with already-delivered data (e.g. a retransmission the peer
    // sent because our first ACK was lost in transit). Added during
    // self-review because this exact case — sequence number strictly behind
    // `receiveNext`, and the segment's end not extending past it either — is
    // easy to get wrong (double-delivering bytes, or corrupting the read
    // queue by re-appending them) and isn't exercised by any of the three
    // required tests above.
    @Test func `discards a fully-duplicate retransmission without re-delivering or corrupting the read queue`() async throws {
        let connection = try await establishedConnection()

        var data = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1001))
        data.flags = [.ack]
        await connection.receive(data, payload: [0x01, 0x02, 0x03])
        _ = await collectExactly(1, from: connection.outboundPackets)  // the first ACK
        let firstRead = await connection.read()
        #expect(firstRead == [0x01, 0x02, 0x03])

        // Peer retransmits the exact same segment (as if our ACK were lost).
        await connection.receive(data, payload: [0x01, 0x02, 0x03])
        let retransmitResponse = await collectExactly(1, from: connection.outboundPackets)

        let secondRead = await connection.read()
        #expect(secondRead == nil || secondRead?.isEmpty == true)  // not re-delivered
        #expect(retransmitResponse.contains { $0.header.acknowledgmentNumber == TCPSequenceNumber(504) })  // still ACKs the current cumulative position
    }
}

/// Drives a `TCPConnection` through a full handshake for tests that need an
/// established connection as their starting point, consuming the one segment
/// (the SYN-ACK) that handshake puts on `outboundPackets` so each test starts
/// with an empty stream.
private func establishedConnection() async throws -> TCPConnection {
    let connection = TCPConnection(localISS: .init(1000))
    var syn = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(500), acknowledgmentNumber: .init(0))
    syn.flags = [.syn]
    await connection.receive(syn, payload: [])
    _ = await collectExactly(1, from: connection.outboundPackets)  // the SYN-ACK
    var ack = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1001))
    ack.flags = [.ack]
    // A real peer always advertises a receive window in its final
    // handshake ACK; this connection now records it (RFC 793 §3.9's
    // SYN-RECEIVED rule) instead of assuming UInt16.max.
    ack.window = 65535
    await connection.receive(ack, payload: [])  // completes the handshake; emits nothing
    return connection
}
