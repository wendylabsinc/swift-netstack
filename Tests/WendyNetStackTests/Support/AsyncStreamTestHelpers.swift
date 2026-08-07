@testable import WendyNetStack

/// Drains exactly `count` elements from an `AsyncStream`, for tests that
/// know precisely how many outbound segments/packets a given action should
/// have produced. Each `next()` call here returns immediately without real
/// suspension as long as the producer already yielded (synchronously) by
/// the time this runs — true for every use in this test target, since
/// `TCPConnection`'s actor methods always finish yielding before the
/// `await` on them returns to the caller.
func collectExactly<Element>(_ count: Int, from stream: AsyncStream<Element>) async -> [Element] {
    var iterator = stream.makeAsyncIterator()
    var results: [Element] = []
    for _ in 0..<count {
        guard let next = await iterator.next() else { break }
        results.append(next)
    }
    return results
}

/// Runs `action` and returns everything `connection` put on `outboundPackets`
/// while it ran — however many segments that turns out to be, including none.
///
/// This is the tool for the tests whose whole point is that some input draws
/// *no* outbound segment at all (a dropped RST, a clock advance with nothing
/// overdue, a `close()` still blocked behind a full send window).
/// `collectExactly(0, from:)` cannot express that claim — it never calls
/// `next()`, so it succeeds no matter what the stream holds — and neither can
/// racing one `next()` against a `Task.sleep`, which looks like the obvious
/// answer and is actively destructive:
/// `AsyncStream.Iterator.next()` installs a cancellation handler that
/// *finishes the stream*, so the moment the timeout wins and the losing read
/// is cancelled, `outboundPackets` is terminated for the rest of the test and
/// every later `collectExactly` silently returns nothing.
///
/// Reading the connection's own monotonic emission counter on both sides of
/// `action` sidesteps that entirely, and is exact rather than probabilistic:
/// `TCPConnection` is an actor that yields synchronously, so "how many
/// segments did this action emit" is fully determined by the time `action`'s
/// `await` returns. It is also the strongest claim actually available — a
/// state machine that emitted nothing while being driven cannot spontaneously
/// emit something afterwards without being driven again.
func outboundSegments(
    from connection: TCPConnection,
    whileRunning action: () async -> Void
) async -> [TCPOutboundSegment] {
    let before = await connection.outboundSegmentsEmitted
    await action()
    let after = await connection.outboundSegmentsEmitted
    return await collectExactly(after - before, from: connection.outboundPackets)
}
