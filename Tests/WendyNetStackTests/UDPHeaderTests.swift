import Testing
@testable import WendyNetStack

@Suite struct `udp header` {
    @Test func `parses a well-formed header`() {
        let payload: [UInt8] = [0xDE, 0xAD, 0xBE, 0xEF]
        let segment = UDPHeader.buildSegment(
            sourcePort: 12345, destinationPort: 53, payload: payload,
            sourceAddress: (10, 0, 0, 1), destinationAddress: (10, 99, 0, 1)
        )
        let header = try! segment.withSpan { span in try UDPHeader.parse(span) }
        #expect(header.sourcePort == 12345)
        #expect(header.destinationPort == 53)
        #expect(header.length == UInt16(8 + payload.count))
    }

    @Test func `rejects a truncated header`() {
        let bytes: [UInt8] = [0, 1, 0, 2]  // shorter than 8 bytes
        #expect(throws: UDPParsingError.truncated) {
            try bytes.withSpan { span in try UDPHeader.parse(span) }
        }
    }

    @Test func `round-trips payload through build and parse`() {
        let payload: [UInt8] = Array(0..<100).map { UInt8($0) }
        let segment = UDPHeader.buildSegment(
            sourcePort: 1, destinationPort: 2, payload: payload,
            sourceAddress: (10, 0, 0, 1), destinationAddress: (10, 0, 0, 2)
        )
        #expect(Array(segment.dropFirst(8)) == payload)
    }
}
