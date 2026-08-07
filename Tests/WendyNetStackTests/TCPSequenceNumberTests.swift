import Testing
@testable import WendyNetStack

@Suite struct `tcp sequence number` {
    @Test func `orders normally away from wraparound`() {
        #expect(TCPSequenceNumber(100) < TCPSequenceNumber(200))
        #expect(TCPSequenceNumber(200) > TCPSequenceNumber(100))
    }

    @Test func `orders correctly across the UInt32 wraparound boundary`() {
        // A sequence number just below UInt32.max is "less than" one that has
        // wrapped around past 0 — naive UInt32 comparison gets this backwards.
        let beforeWrap = TCPSequenceNumber(UInt32.max - 10)
        let afterWrap = TCPSequenceNumber(5)
        #expect(beforeWrap < afterWrap)
    }

    @Test func `distance is correct across wraparound`() {
        let beforeWrap = TCPSequenceNumber(UInt32.max - 10)
        let afterWrap = TCPSequenceNumber(5)
        #expect(afterWrap - beforeWrap == 16)  // 10 to wrap + 5 past it + 1
    }

    @Test func `equal sequence numbers are neither less than nor greater than each other`() {
        let a = TCPSequenceNumber(42)
        let b = TCPSequenceNumber(42)
        #expect(!(a < b))
        #expect(!(a > b))
        #expect(a == b)
    }

    @Test func `adding an offset wraps correctly`() {
        let seq = TCPSequenceNumber(UInt32.max - 5)
        #expect(seq + 10 == TCPSequenceNumber(4))
    }

    @Test func `adding a negative offset wraps correctly instead of trapping`() {
        #expect(TCPSequenceNumber(5) + Int32(-3) == TCPSequenceNumber(2))
        // Negative offset that crosses back below zero must wrap around to
        // just under UInt32.max rather than trapping on the conversion.
        #expect(TCPSequenceNumber(2) + Int32(-3) == TCPSequenceNumber(UInt32.max))
    }
}
