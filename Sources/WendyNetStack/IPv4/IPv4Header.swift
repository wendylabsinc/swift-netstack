/// Errors that can occur while parsing an IPv4 header from raw bytes.
public enum IPv4ParsingError: Error, Sendable, Equatable {
    /// Fewer than 20 bytes were supplied.
    case truncated
    /// The ones'-complement checksum over the header did not validate.
    case invalidChecksum
    /// The header declared an IP version other than 4.
    case unsupportedVersion(UInt8)
    /// The header declared IP options (`ihl` other than `5`, i.e. more than
    /// the fixed 20-byte header). This type does not model or preserve IP
    /// options, so headers that carry them are rejected rather than
    /// silently truncated or mishandled on a later `serialize()`.
    case optionsNotSupported(ihl: UInt8)
}

/// A parsed (or to-be-serialized) IPv4 header.
///
/// This models only the fixed 20-byte header (no IP options); `ihl` is
/// always `5`. `parse` rejects any header declaring `ihl != 5` with
/// `.optionsNotSupported`, since this type has no way to preserve options
/// through a later `serialize()`.
public struct IPv4Header: Sendable, Equatable {
    /// IP version. Always `4` for a validly parsed header.
    public var version: UInt8
    /// Internet Header Length, in 32-bit words. `5` means a 20-byte header
    /// with no options.
    public var ihl: UInt8
    /// Total length of the IP datagram (header + payload), in bytes.
    public var totalLength: UInt16
    /// Identification field, used for fragmentation reassembly.
    public var identification: UInt16
    /// Flags: don't-fragment / more-fragments.
    public var flags: UInt8
    /// Fragment offset, in 8-byte units.
    public var fragmentOffset: UInt16
    /// Time-to-live.
    public var ttl: UInt8
    /// Upper-layer protocol number (e.g. 6 = TCP, 17 = UDP).
    public var protocolNumber: UInt8
    /// Header checksum, as read from (or computed for) the wire.
    public var headerChecksum: UInt16
    /// Source IPv4 address, in network byte order (most-significant octet first).
    public var sourceAddress: (UInt8, UInt8, UInt8, UInt8)
    /// Destination IPv4 address, in network byte order (most-significant octet first).
    public var destinationAddress: (UInt8, UInt8, UInt8, UInt8)

    /// Creates a header for serialization. `headerChecksum` is left as `0`
    /// here; `serialize()` computes and inserts the correct value.
    public init(
        version: UInt8 = 4,
        ihl: UInt8 = 5,
        totalLength: UInt16,
        identification: UInt16 = 0,
        flags: UInt8 = 0,
        fragmentOffset: UInt16 = 0,
        ttl: UInt8,
        protocolNumber: UInt8,
        headerChecksum: UInt16 = 0,
        sourceAddress: (UInt8, UInt8, UInt8, UInt8),
        destinationAddress: (UInt8, UInt8, UInt8, UInt8)
    ) {
        self.version = version
        self.ihl = ihl
        self.totalLength = totalLength
        self.identification = identification
        self.flags = flags
        self.fragmentOffset = fragmentOffset
        self.ttl = ttl
        self.protocolNumber = protocolNumber
        self.headerChecksum = headerChecksum
        self.sourceAddress = sourceAddress
        self.destinationAddress = destinationAddress
    }

    public static func == (lhs: IPv4Header, rhs: IPv4Header) -> Bool {
        lhs.version == rhs.version
            && lhs.ihl == rhs.ihl
            && lhs.totalLength == rhs.totalLength
            && lhs.identification == rhs.identification
            && lhs.flags == rhs.flags
            && lhs.fragmentOffset == rhs.fragmentOffset
            && lhs.ttl == rhs.ttl
            && lhs.protocolNumber == rhs.protocolNumber
            && lhs.headerChecksum == rhs.headerChecksum
            && lhs.sourceAddress == rhs.sourceAddress
            && lhs.destinationAddress == rhs.destinationAddress
    }

    /// Parses an IPv4 header from `bytes`, validating the header checksum.
    ///
    /// - Throws: `.truncated` if fewer than 20 bytes are present;
    ///   `.unsupportedVersion` if the version nibble isn't 4;
    ///   `.optionsNotSupported` if `ihl` isn't `5` (i.e. the header declares
    ///   IP options); `.invalidChecksum` if the header checksum doesn't
    ///   validate.
    public static func parse(_ bytes: Span<UInt8>) throws(IPv4ParsingError) -> IPv4Header {
        guard bytes.count >= 20 else {
            throw .truncated
        }

        let versionAndIHL = bytes[0]
        let version = versionAndIHL >> 4
        let ihl = versionAndIHL & 0x0F

        guard version == 4 else {
            throw .unsupportedVersion(version)
        }

        guard ihl == 5 else {
            throw .optionsNotSupported(ihl: ihl)
        }

        // Validate the header checksum: the ones'-complement sum of all
        // 16-bit words in the header (including the checksum field itself)
        // must equal 0xFFFF.
        var sum: UInt32 = 0
        var i = 0
        while i < 20 {
            let word = UInt32(bytes[i]) << 8 | UInt32(bytes[i + 1])
            sum += word
            i += 2
        }
        while sum > 0xFFFF {
            sum = (sum & 0xFFFF) + (sum >> 16)
        }
        guard sum == 0xFFFF else {
            throw .invalidChecksum
        }

        let totalLength = UInt16(bytes[2]) << 8 | UInt16(bytes[3])
        let identification = UInt16(bytes[4]) << 8 | UInt16(bytes[5])
        let flagsAndFragment = UInt16(bytes[6]) << 8 | UInt16(bytes[7])
        let flags = UInt8(flagsAndFragment >> 13)
        let fragmentOffset = flagsAndFragment & 0x1FFF
        let ttl = bytes[8]
        let protocolNumber = bytes[9]
        let headerChecksum = UInt16(bytes[10]) << 8 | UInt16(bytes[11])
        let sourceAddress = (bytes[12], bytes[13], bytes[14], bytes[15])
        let destinationAddress = (bytes[16], bytes[17], bytes[18], bytes[19])

        return IPv4Header(
            version: version,
            ihl: ihl,
            totalLength: totalLength,
            identification: identification,
            flags: flags,
            fragmentOffset: fragmentOffset,
            ttl: ttl,
            protocolNumber: protocolNumber,
            headerChecksum: headerChecksum,
            sourceAddress: sourceAddress,
            destinationAddress: destinationAddress
        )
    }

    /// Serializes this header to its 20-byte wire representation, computing
    /// and inserting a correct header checksum.
    ///
    /// - Parameter payloadLength: The length of the payload that will follow
    ///   this header. When supplied, `totalLength` in the output is
    ///   `20 + payloadLength`, overriding `self.totalLength`. Defaults to
    ///   `nil`, meaning "not specified" — in that case `self.totalLength` is
    ///   used as already set (typically already correct when constructing a
    ///   header for a known payload). Pass `payloadLength` explicitly when
    ///   assembling a header before the final payload length is known.
    public func serialize(payloadLength: Int? = nil) -> [UInt8] {
        var b = [UInt8](repeating: 0, count: 20)

        let effectiveTotalLength: UInt16 =
            payloadLength.map { UInt16(20 + $0) } ?? totalLength

        b[0] = (version << 4) | (ihl & 0x0F)
        b[1] = 0  // DSCP/ECN, not modeled
        b[2] = UInt8(effectiveTotalLength >> 8)
        b[3] = UInt8(effectiveTotalLength & 0xFF)
        b[4] = UInt8(identification >> 8)
        b[5] = UInt8(identification & 0xFF)
        let flagsAndFragment = (UInt16(flags) << 13) | (fragmentOffset & 0x1FFF)
        b[6] = UInt8(flagsAndFragment >> 8)
        b[7] = UInt8(flagsAndFragment & 0xFF)
        b[8] = ttl
        b[9] = protocolNumber
        b[10] = 0  // checksum, computed below
        b[11] = 0
        b[12] = sourceAddress.0; b[13] = sourceAddress.1; b[14] = sourceAddress.2; b[15] = sourceAddress.3
        b[16] = destinationAddress.0; b[17] = destinationAddress.1; b[18] = destinationAddress.2; b[19] = destinationAddress.3

        var sum: UInt32 = 0
        var i = 0
        while i < 20 {
            sum += UInt32(b[i]) << 8 | UInt32(b[i + 1])
            i += 2
        }
        while sum > 0xFFFF {
            sum = (sum & 0xFFFF) + (sum >> 16)
        }
        let checksum = ~UInt16(sum)
        b[10] = UInt8(checksum >> 8)
        b[11] = UInt8(checksum & 0xFF)

        return b
    }
}
