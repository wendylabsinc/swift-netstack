import Testing
@testable import WendyNetStack

@Suite struct `ipv4 header` {
    @Test func `parses a well-formed header`() {
        // A minimal 20-byte IPv4 header: version=4, IHL=5 (20 bytes, no options),
        // total length=40, TTL=64, protocol=6 (TCP), src=10.0.0.1, dst=10.0.0.2,
        // with a correct header checksum computed by hand for this fixture.
        let bytes: [UInt8] = ipv4HeaderFixture(
            totalLength: 40, ttl: 64, proto: 6,
            src: (10, 0, 0, 1), dst: (10, 0, 0, 2)
        )
        let header = try! bytes.withSpan { span in try IPv4Header.parse(span) }
        #expect(header.version == 4)
        #expect(header.ihl == 5)
        #expect(header.totalLength == 40)
        #expect(header.ttl == 64)
        #expect(header.protocolNumber == 6)
        #expect(header.sourceAddress == (10, 0, 0, 1))
        #expect(header.destinationAddress == (10, 0, 0, 2))
    }

    @Test func `rejects a truncated header with a typed error`() {
        let bytes: [UInt8] = Array(repeating: 0, count: 10)  // shorter than 20 bytes
        #expect(throws: IPv4ParsingError.truncated) {
            try bytes.withSpan { span in try IPv4Header.parse(span) }
        }
    }

    @Test func `rejects a header with an invalid checksum`() {
        var bytes = ipv4HeaderFixture(totalLength: 40, ttl: 64, proto: 6, src: (10, 0, 0, 1), dst: (10, 0, 0, 2))
        bytes[10] ^= 0xFF  // corrupt one checksum byte
        #expect(throws: IPv4ParsingError.invalidChecksum) {
            try bytes.withSpan { span in try IPv4Header.parse(span) }
        }
    }

    @Test func `serialize produces a header that round-trips through parse`() {
        let original = IPv4Header(
            totalLength: 40, identification: 0x1234, ttl: 64, protocolNumber: 6,
            sourceAddress: (10, 0, 0, 1), destinationAddress: (10, 0, 0, 2)
        )
        let bytes = original.serialize()
        let reparsed = try! bytes.withSpan { span in try IPv4Header.parse(span) }
        #expect(reparsed.sourceAddress == original.sourceAddress)
        #expect(reparsed.destinationAddress == original.destinationAddress)
        #expect(reparsed.totalLength == original.totalLength)
    }

    @Test func `rejects a header declaring IP options`() {
        var bytes = ipv4HeaderFixture(totalLength: 40, ttl: 64, proto: 6, src: (10, 0, 0, 1), dst: (10, 0, 0, 2))
        bytes[0] = 0x46  // version 4, IHL 6 (declares options this type doesn't model)
        #expect(throws: IPv4ParsingError.optionsNotSupported(ihl: 6)) {
            try bytes.withSpan { span in try IPv4Header.parse(span) }
        }
    }

    @Test func `serialize with an explicit payloadLength overrides the stored totalLength`() {
        // totalLength is deliberately set to a stale/wrong value here; passing
        // payloadLength: 8 to serialize() must override it with 20 + 8 = 28.
        let header = IPv4Header(
            totalLength: 999, ttl: 64, protocolNumber: 17,
            sourceAddress: (10, 0, 0, 1), destinationAddress: (10, 0, 0, 2)
        )
        let bytes = header.serialize(payloadLength: 8)
        let reparsed = try! bytes.withSpan { span in try IPv4Header.parse(span) }
        #expect(reparsed.totalLength == 28)
    }
}

/// Builds a minimal, checksum-correct 20-byte IPv4 header for test fixtures.
private func ipv4HeaderFixture(
    totalLength: UInt16, ttl: UInt8, proto: UInt8,
    src: (UInt8, UInt8, UInt8, UInt8), dst: (UInt8, UInt8, UInt8, UInt8)
) -> [UInt8] {
    var b = [UInt8](repeating: 0, count: 20)
    b[0] = 0x45  // version 4, IHL 5
    b[2] = UInt8(totalLength >> 8); b[3] = UInt8(totalLength & 0xFF)
    b[8] = ttl
    b[9] = proto
    b[12] = src.0; b[13] = src.1; b[14] = src.2; b[15] = src.3
    b[16] = dst.0; b[17] = dst.1; b[18] = dst.2; b[19] = dst.3
    // Compute and insert the correct header checksum (ones'-complement sum of all 16-bit words, with checksum field itself zeroed).
    var sum: UInt32 = 0
    for i in stride(from: 0, to: 20, by: 2) {
        sum += UInt32(b[i]) << 8 | UInt32(b[i + 1])
    }
    while sum > 0xFFFF { sum = (sum & 0xFFFF) + (sum >> 16) }
    let checksum = ~UInt16(sum)
    b[10] = UInt8(checksum >> 8); b[11] = UInt8(checksum & 0xFF)
    return b
}
