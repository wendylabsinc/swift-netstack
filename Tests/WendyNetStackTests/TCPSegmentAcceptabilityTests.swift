import Testing
@testable import WendyNetStack

/// RFC 793 §3.9's *first* processing step for every synchronized state --
/// "first check sequence number", the segment-acceptability test -- which
/// this stack originally never implemented at all. Tasks 9 and 10 both
/// compensated for its absence by bounding individual fields (SND.WL1/WL2,
/// the FIN-coverage check) one at a time; these tests cover the general rule
/// those per-field guards were standing in for.
@Suite struct `tcp segment acceptability` {
    @Test func `a segment with a plausible ack but a wild sequence number cannot poison the send window`() async throws {
        // The exact trace from the final review's C1: SEG.ACK is trivially
        // guessable (it equals SND.UNA, which equals ISS+1 right after the
        // handshake) and passes Task 9's SEG.ACK range guard, but SEG.SEQ is
        // arbitrary. Without the acceptability test this segment's SEG.WND
        // of 0 is accepted as the peer's latest word on its receive window
        // AND pins SND.WL1 at 500_000_000, so no legitimate window update
        // (whose SEG.SEQ is around 501) can ever win the freshness check
        // again -- the send side is permanently stalled.
        let connection = try await establishedConnection(senderMaximumSegmentSize: 100)

        var poison = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(500_000_000), acknowledgmentNumber: .init(1001))
        poison.flags = [.ack]
        poison.window = 0
        // Rejected at the acceptability gate, which per §3.9 answers with a
        // bare ACK at RCV.NXT.
        let onPoison = await outboundSegments(from: connection) {
            await connection.receive(poison, payload: [])
        }
        #expect(onPoison.count == 1)

        var freshUpdate = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(700), acknowledgmentNumber: .init(1001))
        freshUpdate.flags = [.ack]
        freshUpdate.window = 300
        await outboundSegments(from: connection) {
            await connection.receive(freshUpdate, payload: [])
        }

        let sent = await outboundSegments(from: connection) {
            await connection.write(Array(repeating: 0xFF, count: 300))
        }
        let totalBytesSent = sent.reduce(0) { $0 + $1.payload.count }
        #expect(totalBytesSent == 300)
    }

    @Test func `an unacceptable segment is answered with a bare ack at the current receive position and its payload is dropped`() async throws {
        // RFC 793 §3.9: "If an incoming segment is not acceptable, an
        // acknowledgment should be sent in reply ... <SEQ=SND.NXT><ACK=RCV.NXT>
        // <CTL=ACK>. After sending the acknowledgment, drop the unacceptable
        // segment and return."
        let connection = try await establishedConnection()

        var farAhead = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(9_000_000), acknowledgmentNumber: .init(1001))
        farAhead.flags = [.ack]
        let response = await outboundSegments(from: connection) {
            await connection.receive(farAhead, payload: [0xAA, 0xBB])
        }

        #expect(response.count == 1)
        #expect(response[0].header.flags == [.ack])
        #expect(response[0].header.acknowledgmentNumber == TCPSequenceNumber(501))  // RCV.NXT, unmoved
        #expect(response[0].header.sequenceNumber == TCPSequenceNumber(1001))  // SND.NXT

        // The payload must not have been buffered out-of-order either: a
        // segment 9 million bytes ahead of RCV.NXT is not something this
        // connection should be holding memory for.
        #expect(response[0].header.options.selectiveAcks.isEmpty)

        // And the gap it would have created must not exist: the genuinely
        // next in-order segment is delivered normally.
        var inOrder = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1001))
        inOrder.flags = [.ack]
        var delivered: [UInt8] = []
        await outboundSegments(from: connection) {
            delivered = await inboundBytes(from: connection) {
                await connection.receive(inOrder, payload: [0x01, 0x02])
            }
        }
        #expect(delivered == [0x01, 0x02])
    }

    @Test func `a segment ending exactly at the receive window's edge is still acceptable`() async throws {
        // The boundary the acceptability test has to get right: RCV.NXT +
        // RCV.WND is exclusive, so a zero-length segment at exactly that
        // sequence number is NOT acceptable while one octet below it is.
        let connection = try await establishedConnection()

        var atEdge = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501 + 65_534), acknowledgmentNumber: .init(1001))
        atEdge.flags = [.ack]
        let inside = await outboundSegments(from: connection) {
            await connection.receive(atEdge, payload: [])
        }
        #expect(inside.isEmpty)  // acceptable: processed normally, and a bare ACK carries no reply

        var pastEdge = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501 + 65_535), acknowledgmentNumber: .init(1001))
        pastEdge.flags = [.ack]
        let outside = await outboundSegments(from: connection) {
            await connection.receive(pastEdge, payload: [])
        }
        #expect(outside.count == 1)  // not acceptable: bare ACK in reply
        #expect(outside[0].header.acknowledgmentNumber == TCPSequenceNumber(501))
    }

    @Test func `with window scaling negotiated the acceptable window is the scaled one this side actually advertised`() async throws {
        // RFC 7323 §2.2/§2.3: once both sides carry the Window Scale option,
        // the peer interprets every window this side advertises as
        // `advertisedWindow << localWindowScaleShift`. The acceptability test
        // has to agree with that advertisement, or it rejects — and forces the
        // peer to retransmit — exactly the data this side told the peer it was
        // free to send.
        let connection = try await establishedConnection(localWindowScaleShift: 7, peerWindowScaleShift: 7)

        // RCV.NXT is 501. The *unscaled* edge is 501 + 65535 = 66036; the
        // scaled one is 501 + (65535 << 7) = 8_388_981. This segment sits
        // squarely between the two, so it is unacceptable under the unscaled
        // reading and acceptable under the scaled one.
        var beyondUnscaledEdge = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(100_501), acknowledgmentNumber: .init(1001))
        beyondUnscaledEdge.flags = [.ack]
        let response = await outboundSegments(from: connection) {
            await connection.receive(beyondUnscaledEdge, payload: [0xAA, 0xBB])
        }

        // Accepted means "buffered out of order and SACKed", not "dropped with
        // a bare ACK": the SACK block is the observable proof the payload was
        // actually retained rather than discarded at the acceptability gate.
        #expect(response.count == 1)
        #expect(response[0].header.acknowledgmentNumber == TCPSequenceNumber(501))  // still the cumulative position
        #expect(response[0].header.options.selectiveAcks.count == 1)
        #expect(response[0].header.options.selectiveAcks.first?.0 == TCPSequenceNumber(100_501))
        #expect(response[0].header.options.selectiveAcks.first?.1 == TCPSequenceNumber(100_503))

        // The scaled window is not unbounded either: past `RCV.NXT + (65535 << 7)`
        // a segment is still unacceptable, and is answered with a bare,
        // SACK-preserving ACK rather than being buffered.
        var beyondScaledEdge = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501 + 8_388_480), acknowledgmentNumber: .init(1001))
        beyondScaledEdge.flags = [.ack]
        let rejected = await outboundSegments(from: connection) {
            await connection.receive(beyondScaledEdge, payload: [0xCC])
        }
        #expect(rejected.count == 1)
        #expect(rejected[0].header.options.selectiveAcks.count == 1)  // unchanged: only the first segment is held
        #expect(rejected[0].header.options.selectiveAcks.first?.0 == TCPSequenceNumber(100_501))
    }

    @Test func `without window scaling negotiated the acceptable window stays unscaled`() async throws {
        // The other half of the pair: offering a shift that never gets
        // negotiated (the peer's SYN carries no Window Scale option) must not
        // widen this side's acceptable window, since the SYN-ACK correspondingly
        // withholds the option and the peer reads our window unscaled.
        let connection = try await establishedConnection(localWindowScaleShift: 7, peerWindowScaleShift: nil)

        var beyondUnscaledEdge = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(100_501), acknowledgmentNumber: .init(1001))
        beyondUnscaledEdge.flags = [.ack]
        let response = await outboundSegments(from: connection) {
            await connection.receive(beyondUnscaledEdge, payload: [0xAA, 0xBB])
        }

        #expect(response.count == 1)
        #expect(response[0].header.acknowledgmentNumber == TCPSequenceNumber(501))
        #expect(response[0].header.options.selectiveAcks.isEmpty)  // dropped, not buffered
    }

    @Test func `an inbound RST outside the receive window is ignored rather than destroying the connection`() async throws {
        // RFC 793 §3.9 requires the sequence check to run *before* the RST
        // bit is honored (and, uniquely for RST, an unacceptable segment is
        // dropped silently rather than answered with an ACK). RFC 5961
        // tightens this further precisely because blind-reset attacks are
        // practical.
        let connection = try await establishedConnection()

        var blindReset = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(123_456), acknowledgmentNumber: .init(1001))
        blindReset.flags = [.rst]
        let response = await outboundSegments(from: connection) {
            await connection.receive(blindReset, payload: [])
        }

        #expect(response.isEmpty)  // dropped silently: no ACK for an unacceptable RST
        #expect(await connection.state == .established)
    }

    @Test func `an inbound RST inside the receive window still resets the connection`() async throws {
        let connection = try await establishedConnection()

        var reset = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1001))
        reset.flags = [.rst]
        await outboundSegments(from: connection) {
            await connection.receive(reset, payload: [])
        }

        #expect(await connection.state == .closed)
    }
}

/// Drives a `TCPConnection` through a full handshake for tests that need an
/// established connection as their starting point, consuming everything that
/// handshake puts on `outboundPackets` so each test starts with an empty
/// stream. Mirrors the private helper of the same name/shape in this target's
/// other test files.
private func establishedConnection(
    senderMaximumSegmentSize: Int = 536,
    localWindowScaleShift: UInt8? = nil,
    peerWindowScaleShift: UInt8? = nil
) async throws -> TCPConnection {
    let connection = TCPConnection(
        localISS: .init(1000),
        senderMaximumSegmentSize: senderMaximumSegmentSize,
        localWindowScaleShift: localWindowScaleShift
    )
    var syn = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(500), acknowledgmentNumber: .init(0))
    syn.flags = [.syn]
    syn.options.windowScale = peerWindowScaleShift
    await outboundSegments(from: connection) {
        await connection.receive(syn, payload: [])
    }
    var ack = TCPHeader(sourcePort: 5000, destinationPort: 80, sequenceNumber: .init(501), acknowledgmentNumber: .init(1001))
    ack.flags = [.ack]
    ack.window = 65535
    await outboundSegments(from: connection) {
        await connection.receive(ack, payload: [])
    }
    return connection
}
