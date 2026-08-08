import Testing
@testable import WendyNetStack

@Suite struct `tcp connection data transfer` {
    @Test func `delivers in-order data and generates an ack`() async throws {
        let connection = try await establishedConnection()

        var data = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1001))
        data.flags = [.ack]
        var delivered: [[UInt8]] = []
        let response = await outboundSegments(from: connection) {
            delivered = await inboundChunks(from: connection) {
                await connection.receive(data, payload: [0x01, 0x02, 0x03])
            }
        }

        #expect(delivered == [[0x01, 0x02, 0x03]])
        #expect(response.contains { $0.header.flags.contains(.ack) && $0.header.acknowledgmentNumber == TCPSequenceNumber(504) })
    }

    @Test func `buffers an out-of-order segment and generates a duplicate ack instead of delivering it`() async throws {
        let connection = try await establishedConnection()

        var outOfOrder = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(510), acknowledgmentNumber: .init(1001))
        outOfOrder.flags = [.ack]
        var delivered: [[UInt8]] = []
        let response = await outboundSegments(from: connection) {
            delivered = await inboundChunks(from: connection) {
                await connection.receive(outOfOrder, payload: [0xAA, 0xBB])
            }
        }

        // Nothing at all on `inbound` — not an empty chunk, no chunk. The
        // exact-delta helper is what makes this a real claim: it would have
        // returned whatever was actually yielded.
        #expect(delivered.isEmpty)
        #expect(response.contains { $0.header.acknowledgmentNumber == TCPSequenceNumber(501) })  // still expecting 501, not 512
    }

    @Test func `delivers buffered out-of-order data in order once the gap is filled`() async throws {
        let connection = try await establishedConnection()

        var outOfOrder = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(504), acknowledgmentNumber: .init(1001))
        outOfOrder.flags = [.ack]
        var whileGapped: [[UInt8]] = []
        await outboundSegments(from: connection) {
            whileGapped = await inboundChunks(from: connection) {
                await connection.receive(outOfOrder, payload: [0xAA, 0xBB, 0xCC])
            }
        }
        #expect(whileGapped.isEmpty)

        var gapFiller = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1001))
        gapFiller.flags = [.ack]
        var merged: [[UInt8]] = []
        await outboundSegments(from: connection) {
            merged = await inboundChunks(from: connection) {
                await connection.receive(gapFiller, payload: [0x01, 0x02, 0x03])
            }
        }

        // One contiguous run, delivered as one chunk: the gap-filling segment
        // and everything the buffer could now merge behind it are yielded
        // together, not as two separately-observable pieces.
        #expect(merged == [[0x01, 0x02, 0x03, 0xAA, 0xBB, 0xCC]])
    }

    // Not in the brief's required test list: a segment that overlaps
    // *entirely* with already-delivered data (e.g. a retransmission the peer
    // sent because our first ACK was lost in transit). Added during
    // self-review because this exact case — sequence number strictly behind
    // `receiveNext`, and the segment's end not extending past it either — is
    // easy to get wrong (double-delivering bytes, or corrupting the read
    // queue by re-appending them) and isn't exercised by any of the three
    // required tests above.
    @Test func `discards a fully-duplicate retransmission without re-delivering it`() async throws {
        let connection = try await establishedConnection()

        var data = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1001))
        data.flags = [.ack]
        var firstDelivery: [[UInt8]] = []
        await outboundSegments(from: connection) {
            firstDelivery = await inboundChunks(from: connection) {
                await connection.receive(data, payload: [0x01, 0x02, 0x03])
            }
        }
        #expect(firstDelivery == [[0x01, 0x02, 0x03]])

        // Peer retransmits the exact same segment (as if our ACK were lost).
        var secondDelivery: [[UInt8]] = []
        let retransmitResponse = await outboundSegments(from: connection) {
            secondDelivery = await inboundChunks(from: connection) {
                await connection.receive(data, payload: [0x01, 0x02, 0x03])
            }
        }

        #expect(secondDelivery.isEmpty)  // not re-delivered
        #expect(retransmitResponse.contains { $0.header.acknowledgmentNumber == TCPSequenceNumber(504) })  // still ACKs the current cumulative position
    }

    // MARK: - End of stream

    /// The actual EOF signal `CloudTunnel.relay`'s `readFlow` needs: once the
    /// peer's FIN has been processed, iterating `inbound` *terminates* rather
    /// than suspending forever waiting for bytes that can never arrive.
    ///
    /// Written as a `for await` over the whole stream (not a single
    /// `first { _ in true }`) so it asserts both halves at once: every real
    /// byte still comes out, and only then does the loop end.
    @Test func `finishes the inbound stream once the peer's fin has been processed`() async throws {
        let connection = try await establishedConnection()

        var data = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1001))
        data.flags = [.ack]
        await outboundSegments(from: connection) {
            await connection.receive(data, payload: [0x01, 0x02, 0x03])
        }

        var fin = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(504), acknowledgmentNumber: .init(1001))
        fin.flags = [.fin, .ack]
        await outboundSegments(from: connection) {
            await connection.receive(fin, payload: [])
        }
        #expect(await connection.state == .closeWait)

        var received: [[UInt8]] = []
        for await chunk in connection.inbound {
            received.append(chunk)
        }
        #expect(received == [[0x01, 0x02, 0x03]])
    }

    /// A FIN that piggybacks the last chunk of payload (RFC 793 §3.3: the FIN
    /// occupies the sequence number immediately after that payload) — one
    /// `receive(_:payload:)` call that both delivers data and ends the stream.
    ///
    /// This is the ordering the implementation has to get right: the payload
    /// must be yielded *before* the continuation is finished, or those final
    /// bytes are silently dropped in favor of jumping straight to EOF. The
    /// `for await` below would still terminate either way; only the collected
    /// bytes distinguish the two.
    @Test func `delivers data piggybacked on the fin segment before finishing the stream`() async throws {
        let connection = try await establishedConnection()

        var finWithData = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1001))
        finWithData.flags = [.fin, .ack]
        let response = await outboundSegments(from: connection) {
            await connection.receive(finWithData, payload: [0xDD, 0xEE])
        }

        #expect(await connection.state == .closeWait)
        // The ACK covers the payload *and* the FIN's own sequence number:
        // 501 + 2 payload octets + 1 for the FIN.
        #expect(response.contains { $0.header.acknowledgmentNumber == TCPSequenceNumber(504) })

        var received: [[UInt8]] = []
        for await chunk in connection.inbound {
            received.append(chunk)
        }
        #expect(received == [[0xDD, 0xEE]])
    }

    /// An abrupt reset is an end-of-stream too, and it has to reach a consumer
    /// that is already parked in `next()` — the normal shape for
    /// `CloudTunnel.relay`'s reader, which spends essentially all of its time
    /// suspended there. A `finish()` that only took effect for *future*
    /// iterations would leave that reader hung forever on a connection the
    /// state machine has already declared `.closed`.
    ///
    /// The waiter is never cancelled: `AsyncStream.Iterator.next()`'s
    /// cancellation handler finishes the stream itself, so cancelling it would
    /// prove nothing about `resetConnection()`.
    @Test func `finishes the inbound stream on an inbound rst even with a consumer already awaiting`() async throws {
        let connection = try await establishedConnection()

        async let waited = firstInboundChunk(of: connection)
        // Give the waiter a chance to actually reach the suspension point
        // before the reset lands. Not load-bearing for the assertion (a
        // finished stream returns `nil` from a `next()` started afterwards
        // too), only for the scenario the test claims to cover.
        await Task.yield()

        var rst = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1001))
        rst.flags = [.rst]
        await outboundSegments(from: connection) {
            await connection.receive(rst, payload: [])
        }
        #expect(await connection.state == .closed)

        #expect(await waited == nil)
    }
}

/// Awaits exactly one element of `connection.inbound`, as a named function so
/// the test above can start it with `async let` — a structured child task,
/// rather than an unstructured detached one.
private func firstInboundChunk(of connection: TCPConnection) async -> [UInt8]? {
    var iterator = connection.inbound.makeAsyncIterator()
    return await iterator.next()
}

/// Drives a `TCPConnection` through a full handshake for tests that need an
/// established connection as their starting point, consuming everything that
/// handshake puts on `outboundPackets` so each test starts with an empty
/// stream.
private func establishedConnection() async throws -> TCPConnection {
    let connection = TCPConnection(localISS: .init(1000))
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
