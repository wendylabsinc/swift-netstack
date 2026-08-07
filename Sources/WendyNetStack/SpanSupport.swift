/// Bridges from `Array<UInt8>` to a borrowed `Span<UInt8>` view.
///
/// The standard library's `Array.span` convenience property is only
/// available starting macOS 26 / iOS 26, which is newer than this package's
/// deployment target (macOS 15 / iOS 18). `Span` itself, and
/// `UnsafeBufferPointer.span`, have no such restriction, so this helper
/// bridges through `withUnsafeBufferPointer` instead.
extension Array where Element == UInt8 {
    /// Calls `body` with a `Span<UInt8>` borrowing this array's storage.
    ///
    /// The span (and anything derived from it) must not escape `body`.
    func withSpan<E: Error, R>(_ body: (Span<UInt8>) throws(E) -> R) throws(E) -> R {
        try withUnsafeBufferPointer { buffer throws(E) -> R in
            try body(buffer.span)
        }
    }
}
