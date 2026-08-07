import Testing
@testable import WendyNetStack

@Suite struct `tcp header` {
    @Test func `parses flags correctly`() {
        var header = TCPHeader(sourcePort: 1000, destinationPort: 80, sequenceNumber: .init(0), acknowledgmentNumber: .init(0))
        header.flags = [.syn]
        let bytes = header.serialize(payload: [], sourceAddress: (10, 0, 0, 1), destinationAddress: (10, 0, 0, 2))
        let reparsed = try! bytes.withSpan { span in try TCPHeader.parse(span) }
        #expect(reparsed.flags == [.syn])
    }

    @Test func `round-trips MSS, window scale, and SACK-permitted options`() {
        var header = TCPHeader(sourcePort: 1000, destinationPort: 80, sequenceNumber: .init(100), acknowledgmentNumber: .init(0))
        header.flags = [.syn]
        header.options.maximumSegmentSize = 1460
        header.options.windowScale = 7
        header.options.sackPermitted = true
        let bytes = header.serialize(payload: [], sourceAddress: (10, 0, 0, 1), destinationAddress: (10, 0, 0, 2))
        let reparsed = try! bytes.withSpan { span in try TCPHeader.parse(span) }
        #expect(reparsed.options.maximumSegmentSize == 1460)
        #expect(reparsed.options.windowScale == 7)
        #expect(reparsed.options.sackPermitted == true)
    }

    @Test func `round-trips SACK blocks on a data segment`() {
        var header = TCPHeader(sourcePort: 1000, destinationPort: 80, sequenceNumber: .init(500), acknowledgmentNumber: .init(1000))
        header.flags = [.ack]
        header.options.selectiveAcks = [(.init(1010), .init(1020)), (.init(1030), .init(1040))]
        let bytes = header.serialize(payload: [], sourceAddress: (10, 0, 0, 1), destinationAddress: (10, 0, 0, 2))
        let reparsed = try! bytes.withSpan { span in try TCPHeader.parse(span) }
        #expect(reparsed.options.selectiveAcks.count == 2)
        #expect(reparsed.options.selectiveAcks[0].0 == TCPSequenceNumber(1010))
    }

    @Test func `round-trips timestamp option`() {
        var header = TCPHeader(sourcePort: 1000, destinationPort: 80, sequenceNumber: .init(0), acknowledgmentNumber: .init(0))
        header.flags = [.ack]
        header.options.timestamp = (value: 0x1000, echoReply: 0x2000)
        let bytes = header.serialize(payload: [], sourceAddress: (10, 0, 0, 1), destinationAddress: (10, 0, 0, 2))
        let reparsed = try! bytes.withSpan { span in try TCPHeader.parse(span) }
        #expect(reparsed.options.timestamp?.value == 0x1000)
        #expect(reparsed.options.timestamp?.echoReply == 0x2000)
    }

    @Test func `round-trips the full option set (MSS, window scale, SACK-permitted, SACK blocks, timestamp) at the data-offset boundary`() {
        var header = TCPHeader(sourcePort: 1000, destinationPort: 80, sequenceNumber: .init(500), acknowledgmentNumber: .init(1000))
        header.flags = [.syn, .ack]
        header.options.maximumSegmentSize = 1460
        header.options.windowScale = 7
        header.options.sackPermitted = true
        header.options.timestamp = (value: 0xAABBCCDD, echoReply: 0x11223344)
        header.options.selectiveAcks = [(.init(1010), .init(1020)), (.init(1030), .init(1040))]
        // Combined unpadded option size: 4 (MSS) + 2 (SACK-permitted) + 10 (timestamp)
        // + 3 (window scale) + 18 (SACK, 2 blocks) = 37 bytes -> padded to 40 bytes ->
        // dataOffset = 5 + 10 = 15 words, exactly the max the 4-bit field can represent.
        #expect(header.dataOffset == 15)

        let bytes = header.serialize(payload: [1, 2, 3], sourceAddress: (10, 0, 0, 1), destinationAddress: (10, 0, 0, 2))
        #expect(bytes.count == 60 + 3)

        let reparsed = try! bytes.withSpan { span in try TCPHeader.parse(span) }
        #expect(reparsed.flags == [.syn, .ack])
        #expect(reparsed.sequenceNumber == TCPSequenceNumber(500))
        #expect(reparsed.acknowledgmentNumber == TCPSequenceNumber(1000))
        #expect(reparsed.options.maximumSegmentSize == 1460)
        #expect(reparsed.options.windowScale == 7)
        #expect(reparsed.options.sackPermitted == true)
        #expect(reparsed.options.timestamp?.value == 0xAABBCCDD)
        #expect(reparsed.options.timestamp?.echoReply == 0x11223344)
        #expect(reparsed.options.selectiveAcks.count == 2)
        #expect(reparsed.options.selectiveAcks[0].0 == TCPSequenceNumber(1010))
        #expect(reparsed.options.selectiveAcks[0].1 == TCPSequenceNumber(1020))
        #expect(reparsed.options.selectiveAcks[1].0 == TCPSequenceNumber(1030))
        #expect(reparsed.options.selectiveAcks[1].1 == TCPSequenceNumber(1040))
        // Re-serializing the reparsed header should be byte-for-byte identical
        // (checksum included), confirming the round-trip is fully self-consistent.
        let reparsedBytes = reparsed.serialize(payload: [1, 2, 3], sourceAddress: (10, 0, 0, 1), destinationAddress: (10, 0, 0, 2))
        #expect(reparsedBytes == bytes)
    }

    @Test func `rejects a truncated header`() {
        let bytes: [UInt8] = Array(repeating: 0, count: 10)  // shorter than 20 bytes
        #expect(throws: TCPParsingError.truncated) {
            try bytes.withSpan { span in try TCPHeader.parse(span) }
        }
    }

    @Test func `rejects a data offset that exceeds the actual buffer length`() {
        var bytes = [UInt8](repeating: 0, count: 20)
        bytes[12] = 0xF0  // data offset = 15 words = 60 bytes, but buffer is only 20
        #expect(throws: TCPParsingError.self) {
            try bytes.withSpan { span in try TCPHeader.parse(span) }
        }
    }
}
