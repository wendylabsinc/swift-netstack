/// A TCP sequence number, wrapping a `UInt32` with RFC 793 §3.3's
/// modular arithmetic and ordering semantics.
///
/// TCP sequence numbers are 32-bit values that wrap around (modulo 2^32) as
/// a connection sends data. Because of this, ordering two sequence numbers
/// cannot use naive unsigned comparison: a number just below `UInt32.max`
/// must compare as "less than" a small number that has wrapped around past
/// zero. RFC 793 §3.3 defines this via signed-difference comparison, which
/// `Comparable` conformance below implements.
public struct TCPSequenceNumber: Sendable, Equatable {
    /// The underlying 32-bit sequence number, as it appears on the wire.
    public let rawValue: UInt32

    public init(_ rawValue: UInt32) {
        self.rawValue = rawValue
    }
}

extension TCPSequenceNumber: Comparable {
    /// RFC 793 §3.3: comparison is defined via signed difference, not raw
    /// unsigned ordering, so it stays correct across the wraparound boundary.
    public static func < (lhs: TCPSequenceNumber, rhs: TCPSequenceNumber) -> Bool {
        Int32(bitPattern: lhs.rawValue &- rhs.rawValue) < 0
    }
}

extension TCPSequenceNumber {
    /// Advances this sequence number by `rhs`, wrapping modulo 2^32.
    public static func + (lhs: TCPSequenceNumber, rhs: some BinaryInteger) -> TCPSequenceNumber {
        TCPSequenceNumber(lhs.rawValue &+ UInt32(rhs))
    }

    /// Signed distance from `rhs` to `lhs` (`lhs - rhs`), correct across wraparound.
    public static func - (lhs: TCPSequenceNumber, rhs: TCPSequenceNumber) -> Int32 {
        Int32(bitPattern: lhs.rawValue &- rhs.rawValue)
    }
}
