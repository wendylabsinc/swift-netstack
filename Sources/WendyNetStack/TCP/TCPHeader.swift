/// Errors that can occur while parsing a TCP header from raw bytes.
public enum TCPParsingError: Error, Sendable, Equatable {
    /// Fewer than 20 bytes were supplied (the minimum fixed TCP header size).
    case truncated
    /// The header declared a data offset (in 32-bit words) that is either
    /// smaller than the fixed header's 5 words (20 bytes) or larger than the
    /// number of bytes actually supplied.
    case invalidDataOffset(words: UInt8)
    /// A TCP option's TLV encoding was malformed: a length byte was missing,
    /// a fixed-size option kind (MSS/window-scale/SACK-permitted/timestamps)
    /// had the wrong length, a SACK option's length wasn't `2 + 8*n`, or an
    /// option's declared length would run past the header's data offset.
    case malformedOptions
}

/// TCP control bits (RFC 793 §3.1), modeled as an `OptionSet`.
///
/// Only the six flags consumers of this stack need (FIN/SYN/RST/PSH/ACK/URG)
/// are modeled; ECE and CWR (the two high bits of the same wire byte, added
/// by RFC 3168 for ECN) are intentionally not — nothing in this task's tests
/// or downstream connection-handling logic (Tasks 8+) reads or sets them.
/// `parse` masks them off; `serialize` always writes them as `0`.
public struct TCPFlags: OptionSet, Sendable, Equatable {
    public let rawValue: UInt8

    public init(rawValue: UInt8) {
        self.rawValue = rawValue
    }

    public static let fin = TCPFlags(rawValue: 1 << 0)
    public static let syn = TCPFlags(rawValue: 1 << 1)
    public static let rst = TCPFlags(rawValue: 1 << 2)
    public static let psh = TCPFlags(rawValue: 1 << 3)
    public static let ack = TCPFlags(rawValue: 1 << 4)
    public static let urg = TCPFlags(rawValue: 1 << 5)

    /// Mask covering every modeled flag bit, used to strip ECE/CWR when parsing.
    fileprivate static let allModeledBits: UInt8 = 0b0011_1111
}

/// The parsed (or to-be-set) TCP options for a header.
///
/// Models the options this stack needs (RFC 1323/7323 window scale and
/// timestamps, RFC 2018 SACK-permitted/SACK), not the full option space —
/// any other option kind encountered while parsing is skipped over (not
/// preserved) since nothing downstream needs to round-trip unrecognized
/// options.
public struct TCPOptions: Sendable, Equatable {
    /// Maximum Segment Size (kind 2), negotiated only on `SYN` segments.
    public var maximumSegmentSize: UInt16?
    /// Window scale shift count (kind 3, RFC 7323 §2.2), negotiated only on
    /// `SYN` segments.
    public var windowScale: UInt8?
    /// SACK-permitted (kind 4, RFC 2018 §2), a zero-length-payload option
    /// negotiated only on `SYN` segments.
    public var sackPermitted: Bool
    /// SACK blocks (kind 5, RFC 2018 §3): up to 4 (left edge, right edge)
    /// sequence-number ranges describing out-of-order data the receiver holds.
    public var selectiveAcks: [(TCPSequenceNumber, TCPSequenceNumber)]
    /// Timestamps (kind 8, RFC 7323 §3): (TSval, TSecr).
    public var timestamp: (value: UInt32, echoReply: UInt32)?

    public init(
        maximumSegmentSize: UInt16? = nil,
        windowScale: UInt8? = nil,
        sackPermitted: Bool = false,
        selectiveAcks: [(TCPSequenceNumber, TCPSequenceNumber)] = [],
        timestamp: (value: UInt32, echoReply: UInt32)? = nil
    ) {
        self.maximumSegmentSize = maximumSegmentSize
        self.windowScale = windowScale
        self.sackPermitted = sackPermitted
        self.selectiveAcks = selectiveAcks
        self.timestamp = timestamp
    }

    // Tuples aren't `Equatable`-conforming, so `selectiveAcks` and
    // `timestamp` block automatic synthesis; implemented by hand instead.
    public static func == (lhs: TCPOptions, rhs: TCPOptions) -> Bool {
        guard
            lhs.maximumSegmentSize == rhs.maximumSegmentSize,
            lhs.windowScale == rhs.windowScale,
            lhs.sackPermitted == rhs.sackPermitted,
            lhs.selectiveAcks.count == rhs.selectiveAcks.count,
            lhs.timestamp?.value == rhs.timestamp?.value,
            lhs.timestamp?.echoReply == rhs.timestamp?.echoReply
        else {
            return false
        }
        for (l, r) in zip(lhs.selectiveAcks, rhs.selectiveAcks) {
            guard l.0 == r.0, l.1 == r.1 else { return false }
        }
        return true
    }

    /// Encodes the configured options as their unpadded TLV byte sequence
    /// (RFC 793 §3.1 kind/length/payload layout). Does not append
    /// end-of-option-list or padding bytes — `TCPHeader.serialize()` pads the
    /// result to a 4-byte boundary itself.
    func encode() -> [UInt8] {
        var bytes: [UInt8] = []

        if let maximumSegmentSize {
            bytes.append(2)
            bytes.append(4)
            bytes.append(UInt8(maximumSegmentSize >> 8))
            bytes.append(UInt8(maximumSegmentSize & 0xFF))
        }
        if sackPermitted {
            bytes.append(4)
            bytes.append(2)
        }
        if let timestamp {
            bytes.append(8)
            bytes.append(10)
            appendBigEndian(timestamp.value, to: &bytes)
            appendBigEndian(timestamp.echoReply, to: &bytes)
        }
        if let windowScale {
            bytes.append(3)
            bytes.append(3)
            bytes.append(windowScale)
        }
        if !selectiveAcks.isEmpty {
            bytes.append(5)
            bytes.append(UInt8(2 + selectiveAcks.count * 8))
            for (left, right) in selectiveAcks {
                appendBigEndian(left.rawValue, to: &bytes)
                appendBigEndian(right.rawValue, to: &bytes)
            }
        }

        return bytes
    }

    /// Parses the options region `bytes[20..<headerLength]` (the caller has
    /// already validated that `headerLength` is a multiple of 4, at least
    /// 20, and no larger than `bytes.count`).
    fileprivate static func parse(_ bytes: Span<UInt8>, headerLength: Int) throws(TCPParsingError) -> TCPOptions {
        var options = TCPOptions()
        var i = 20

        while i < headerLength {
            let kind = bytes[i]

            if kind == 0 {
                // End of option list: everything from here to headerLength
                // is padding.
                break
            }
            if kind == 1 {
                // No-op: a single byte with no length field.
                i += 1
                continue
            }

            guard i + 1 < headerLength else {
                throw .malformedOptions
            }
            let length = Int(bytes[i + 1])
            guard length >= 2, i + length <= headerLength else {
                throw .malformedOptions
            }

            switch kind {
            case 2:  // Maximum Segment Size
                guard length == 4 else { throw .malformedOptions }
                options.maximumSegmentSize = UInt16(bytes[i + 2]) << 8 | UInt16(bytes[i + 3])
            case 3:  // Window scale
                guard length == 3 else { throw .malformedOptions }
                options.windowScale = bytes[i + 2]
            case 4:  // SACK-permitted
                guard length == 2 else { throw .malformedOptions }
                options.sackPermitted = true
            case 5:  // SACK blocks
                guard (length - 2) % 8 == 0 else { throw .malformedOptions }
                let blockCount = (length - 2) / 8
                var acks: [(TCPSequenceNumber, TCPSequenceNumber)] = []
                acks.reserveCapacity(blockCount)
                for block in 0..<blockCount {
                    let base = i + 2 + block * 8
                    let left = readUInt32(bytes, at: base)
                    let right = readUInt32(bytes, at: base + 4)
                    acks.append((TCPSequenceNumber(left), TCPSequenceNumber(right)))
                }
                options.selectiveAcks = acks
            case 8:  // Timestamps
                guard length == 10 else { throw .malformedOptions }
                let value = readUInt32(bytes, at: i + 2)
                let echoReply = readUInt32(bytes, at: i + 6)
                options.timestamp = (value: value, echoReply: echoReply)
            default:
                // Unrecognized option kind: skip it (not preserved).
                break
            }

            i += length
        }

        return options
    }
}

/// Appends `value`'s four bytes to `bytes`, most-significant byte first.
private func appendBigEndian(_ value: UInt32, to bytes: inout [UInt8]) {
    bytes.append(UInt8((value >> 24) & 0xFF))
    bytes.append(UInt8((value >> 16) & 0xFF))
    bytes.append(UInt8((value >> 8) & 0xFF))
    bytes.append(UInt8(value & 0xFF))
}

/// Reads a big-endian `UInt32` starting at `offset` in `bytes`.
private func readUInt32(_ bytes: Span<UInt8>, at offset: Int) -> UInt32 {
    UInt32(bytes[offset]) << 24
        | UInt32(bytes[offset + 1]) << 16
        | UInt32(bytes[offset + 2]) << 8
        | UInt32(bytes[offset + 3])
}

/// A parsed (or to-be-serialized) TCP header, including options.
///
/// Models the standard 20-byte fixed TCP header (RFC 793 §3.1) plus the
/// option kinds this stack needs: MSS, window scale, SACK-permitted, SACK,
/// and timestamps (see `TCPOptions`).
public struct TCPHeader: Sendable, Equatable {
    /// Source port.
    public var sourcePort: UInt16
    /// Destination port.
    public var destinationPort: UInt16
    /// Sequence number of the first data octet in this segment (or, for
    /// `SYN`, the initial sequence number itself).
    public var sequenceNumber: TCPSequenceNumber
    /// Acknowledgment number: next sequence number the sender expects, valid
    /// only when `flags` contains `.ack`.
    public var acknowledgmentNumber: TCPSequenceNumber
    /// Control bits.
    public var flags: TCPFlags
    /// Receive window size, in bytes (or window-scale units once negotiated).
    public var window: UInt16
    /// Checksum, as read from (or computed for) the wire. Mirrors
    /// `UDPHeader.checksum`: `parse` reads whatever was on the wire without
    /// validating it, since validation requires the pseudo-header (source
    /// and destination addresses) that isn't part of these bytes; a caller
    /// wanting validation must recompute and compare separately.
    public var checksum: UInt16
    /// Urgent pointer, valid only when `flags` contains `.urg`.
    public var urgentPointer: UInt16
    /// Parsed TCP options.
    public var options: TCPOptions

    public init(
        sourcePort: UInt16,
        destinationPort: UInt16,
        sequenceNumber: TCPSequenceNumber,
        acknowledgmentNumber: TCPSequenceNumber,
        flags: TCPFlags = [],
        window: UInt16 = 0,
        checksum: UInt16 = 0,
        urgentPointer: UInt16 = 0,
        options: TCPOptions = TCPOptions()
    ) {
        self.sourcePort = sourcePort
        self.destinationPort = destinationPort
        self.sequenceNumber = sequenceNumber
        self.acknowledgmentNumber = acknowledgmentNumber
        self.flags = flags
        self.window = window
        self.checksum = checksum
        self.urgentPointer = urgentPointer
        self.options = options
    }

    /// The data offset (header length, including options, in 32-bit words)
    /// this header would serialize to. Computed rather than stored, so it
    /// can never drift out of sync with `options` — `serialize()` and this
    /// property share the exact same padded-length calculation.
    public var dataOffset: UInt8 {
        UInt8(5 + paddedOptionsWordCount)
    }

    /// Number of 32-bit words `options` occupies once padded up to a 4-byte
    /// boundary (TCP headers, like IP headers, must be a whole number of
    /// 32-bit words — RFC 793 §3.1 defines the data-offset field in units of
    /// words for exactly this reason). Any options TLV bytes left over after
    /// a partial word are padded with zero bytes; a zero byte is itself the
    /// valid "end of option list" (kind 0) marker, so the padding is not
    /// merely inert filler, it is a well-formed (if terse) options trailer
    /// that `TCPOptions.parse` already stops at.
    private var paddedOptionsWordCount: Int {
        (options.encode().count + 3) / 4
    }

    /// Parses a TCP header (fixed portion + options) from `bytes`.
    ///
    /// - Throws: `.truncated` if fewer than 20 bytes are present;
    ///   `.invalidDataOffset` if the declared data offset is smaller than 5
    ///   words or larger than `bytes.count`; `.malformedOptions` if an
    ///   option's TLV encoding is inconsistent.
    public static func parse(_ bytes: Span<UInt8>) throws(TCPParsingError) -> TCPHeader {
        guard bytes.count >= 20 else {
            throw .truncated
        }

        let sourcePort = UInt16(bytes[0]) << 8 | UInt16(bytes[1])
        let destinationPort = UInt16(bytes[2]) << 8 | UInt16(bytes[3])
        let sequenceNumber = TCPSequenceNumber(readUInt32(bytes, at: 4))
        let acknowledgmentNumber = TCPSequenceNumber(readUInt32(bytes, at: 8))

        let dataOffsetWords = bytes[12] >> 4
        let headerLength = Int(dataOffsetWords) * 4
        guard dataOffsetWords >= 5, headerLength <= bytes.count else {
            throw .invalidDataOffset(words: dataOffsetWords)
        }

        let flags = TCPFlags(rawValue: bytes[13] & TCPFlags.allModeledBits)
        let window = UInt16(bytes[14]) << 8 | UInt16(bytes[15])
        let checksum = UInt16(bytes[16]) << 8 | UInt16(bytes[17])
        let urgentPointer = UInt16(bytes[18]) << 8 | UInt16(bytes[19])

        let options = try TCPOptions.parse(bytes, headerLength: headerLength)

        return TCPHeader(
            sourcePort: sourcePort,
            destinationPort: destinationPort,
            sequenceNumber: sequenceNumber,
            acknowledgmentNumber: acknowledgmentNumber,
            flags: flags,
            window: window,
            checksum: checksum,
            urgentPointer: urgentPointer,
            options: options
        )
    }

    /// Builds a full TCP segment (header + options + payload) with a real
    /// checksum computed over the RFC 793 §3.1 pseudo-header.
    ///
    /// The pseudo-header consists of the source and destination IPv4
    /// addresses, a zero byte, the protocol number (6, TCP), and the TCP
    /// length (header + options + payload), followed by the TCP header (with
    /// checksum field zeroed), options, and payload, zero-padded to an even
    /// length for the ones'-complement sum if necessary.
    public func serialize(
        payload: [UInt8],
        sourceAddress: (UInt8, UInt8, UInt8, UInt8),
        destinationAddress: (UInt8, UInt8, UInt8, UInt8)
    ) -> [UInt8] {
        let optionBytes = options.encode()
        let paddedOptionsLength = paddedOptionsWordCount * 4
        let headerLength = 20 + paddedOptionsLength

        // TCP's data-offset field is 4 bits (max 15 words / 60 bytes), so
        // options are capped at 40 bytes. This is a precondition (not a
        // thrown error) because it's a self-inconsistency in the header the
        // caller constructed, not a wire/attacker-controlled value being
        // parsed — the same category of invariant IPv4Header and UDPHeader
        // leave as a caller responsibility.
        let dataOffsetWords = 5 + paddedOptionsWordCount
        precondition(
            dataOffsetWords <= 15,
            "TCP options (\(optionBytes.count) bytes) exceed the 40-byte maximum representable in the 4-bit data offset field"
        )

        var segment = [UInt8](repeating: 0, count: headerLength + payload.count)
        segment[0] = UInt8(sourcePort >> 8)
        segment[1] = UInt8(sourcePort & 0xFF)
        segment[2] = UInt8(destinationPort >> 8)
        segment[3] = UInt8(destinationPort & 0xFF)
        appendBigEndian(sequenceNumber.rawValue, into: &segment, at: 4)
        appendBigEndian(acknowledgmentNumber.rawValue, into: &segment, at: 8)
        segment[12] = UInt8(dataOffsetWords << 4)
        segment[13] = flags.rawValue
        segment[14] = UInt8(window >> 8)
        segment[15] = UInt8(window & 0xFF)
        segment[16] = 0  // checksum, computed below
        segment[17] = 0
        segment[18] = UInt8(urgentPointer >> 8)
        segment[19] = UInt8(urgentPointer & 0xFF)

        for (index, byte) in optionBytes.enumerated() {
            segment[20 + index] = byte
        }
        // segment[20 + optionBytes.count ..< headerLength] is already zero
        // from initialization: that's the 4-byte-boundary padding, and a
        // zero byte there is a valid "end of option list" (kind 0) marker.

        for (index, byte) in payload.enumerated() {
            segment[headerLength + index] = byte
        }

        var sum: UInt32 = 0

        // Pseudo-header: source IP, dest IP, zero byte, protocol (6, TCP), TCP length.
        sum += UInt32(sourceAddress.0) << 8 | UInt32(sourceAddress.1)
        sum += UInt32(sourceAddress.2) << 8 | UInt32(sourceAddress.3)
        sum += UInt32(destinationAddress.0) << 8 | UInt32(destinationAddress.1)
        sum += UInt32(destinationAddress.2) << 8 | UInt32(destinationAddress.3)
        sum += UInt32(6)  // zero byte + protocol number
        sum += UInt32(segment.count)

        // TCP header + options + payload, as 16-bit words.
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
        let checksum = ~UInt16(sum)
        // Unlike UDP (RFC 768), TCP (RFC 793) has no reserved "no checksum
        // computed" sentinel, so an all-zero computed checksum is
        // transmitted as-is — there is no equivalent all-ones substitution.
        segment[16] = UInt8(checksum >> 8)
        segment[17] = UInt8(checksum & 0xFF)

        return segment
    }
}

/// Writes `value`'s four bytes into `bytes` starting at `offset`, most-significant byte first.
private func appendBigEndian(_ value: UInt32, into bytes: inout [UInt8], at offset: Int) {
    bytes[offset] = UInt8((value >> 24) & 0xFF)
    bytes[offset + 1] = UInt8((value >> 16) & 0xFF)
    bytes[offset + 2] = UInt8((value >> 8) & 0xFF)
    bytes[offset + 3] = UInt8(value & 0xFF)
}
