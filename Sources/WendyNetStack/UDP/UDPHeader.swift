/// Errors that can occur while parsing a UDP header from raw bytes.
public enum UDPParsingError: Error, Sendable, Equatable {
    /// Fewer than 8 bytes were supplied.
    case truncated
}

/// A parsed (or to-be-serialized) UDP header.
///
/// This models only the fixed 8-byte UDP header (source port, destination
/// port, length, checksum); the payload is handled separately by
/// `buildSegment(sourcePort:destinationPort:payload:sourceAddress:destinationAddress:)`.
public struct UDPHeader: Sendable, Equatable {
    /// Source port.
    public var sourcePort: UInt16
    /// Destination port.
    public var destinationPort: UInt16
    /// Length of the UDP header + payload, in bytes.
    public var length: UInt16
    /// Checksum, as read from (or computed for) the wire. Per RFC 768, a
    /// value of `0` means "no checksum computed" for IPv4/UDP.
    public var checksum: UInt16

    public init(
        sourcePort: UInt16,
        destinationPort: UInt16,
        length: UInt16,
        checksum: UInt16
    ) {
        self.sourcePort = sourcePort
        self.destinationPort = destinationPort
        self.length = length
        self.checksum = checksum
    }

    /// Parses a UDP header from `bytes`.
    ///
    /// Per RFC 768, a `0` checksum field means "no checksum was computed"
    /// for IPv4/UDP, so this does not validate the checksum against the
    /// payload — a caller wanting checksum validation must do so separately
    /// using the pseudo-header, since that requires the surrounding IPv4
    /// addresses that aren't part of these 8 bytes.
    ///
    /// - Throws: `.truncated` if fewer than 8 bytes are present.
    public static func parse(_ bytes: Span<UInt8>) throws(UDPParsingError) -> UDPHeader {
        guard bytes.count >= 8 else {
            throw .truncated
        }

        let sourcePort = UInt16(bytes[0]) << 8 | UInt16(bytes[1])
        let destinationPort = UInt16(bytes[2]) << 8 | UInt16(bytes[3])
        let length = UInt16(bytes[4]) << 8 | UInt16(bytes[5])
        let checksum = UInt16(bytes[6]) << 8 | UInt16(bytes[7])

        return UDPHeader(
            sourcePort: sourcePort,
            destinationPort: destinationPort,
            length: length,
            checksum: checksum
        )
    }

    /// Builds a full UDP segment (8-byte header + payload) with a real
    /// checksum computed over the RFC 768 pseudo-header.
    ///
    /// The pseudo-header consists of the source and destination IPv4
    /// addresses, a zero byte, the protocol number (17, UDP), and the UDP
    /// length, followed by the UDP header (with checksum field zeroed) and
    /// the payload, zero-padded to an even length for the ones'-complement
    /// sum if necessary.
    public static func buildSegment(
        sourcePort: UInt16,
        destinationPort: UInt16,
        payload: [UInt8],
        sourceAddress: (UInt8, UInt8, UInt8, UInt8),
        destinationAddress: (UInt8, UInt8, UInt8, UInt8)
    ) -> [UInt8] {
        let length = UInt16(8 + payload.count)

        var segment = [UInt8](repeating: 0, count: 8 + payload.count)
        segment[0] = UInt8(sourcePort >> 8)
        segment[1] = UInt8(sourcePort & 0xFF)
        segment[2] = UInt8(destinationPort >> 8)
        segment[3] = UInt8(destinationPort & 0xFF)
        segment[4] = UInt8(length >> 8)
        segment[5] = UInt8(length & 0xFF)
        segment[6] = 0  // checksum, computed below
        segment[7] = 0
        for i in 0..<payload.count {
            segment[8 + i] = payload[i]
        }

        var sum: UInt32 = 0

        // Pseudo-header: source IP, dest IP, zero byte, protocol (17), UDP length.
        sum += UInt32(sourceAddress.0) << 8 | UInt32(sourceAddress.1)
        sum += UInt32(sourceAddress.2) << 8 | UInt32(sourceAddress.3)
        sum += UInt32(destinationAddress.0) << 8 | UInt32(destinationAddress.1)
        sum += UInt32(destinationAddress.2) << 8 | UInt32(destinationAddress.3)
        sum += UInt32(17)  // zero byte + protocol number
        sum += UInt32(length)

        // UDP header + payload, as 16-bit words.
        var i = 0
        while i + 1 < segment.count {
            sum += UInt32(segment[i]) << 8 | UInt32(segment[i + 1])
            i += 2
        }
        if i < segment.count {
            // Odd trailing byte: pad with a zero low byte.
            sum += UInt32(segment[i]) << 8
        }

        while sum > 0xFFFF {
            sum = (sum & 0xFFFF) + (sum >> 16)
        }
        var checksum = ~UInt16(sum)
        // Per RFC 768, an all-zero computed checksum is transmitted as
        // all-ones, since zero on the wire is reserved to mean "no checksum".
        if checksum == 0 {
            checksum = 0xFFFF
        }

        segment[6] = UInt8(checksum >> 8)
        segment[7] = UInt8(checksum & 0xFF)

        return segment
    }
}
