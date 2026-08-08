@testable import WendyNetStack

/// Runs `action` and returns exactly the segments `connection` put on
/// `outboundPackets` while it ran — however many that turns out to be,
/// including none.
///
/// **This is the helper to reach for.** Every test in this target observes a
/// connection's outbound effects through it, for two reasons:
///
/// 1. **It can't hang.** The count comes from the connection's own monotonic
///    emission counter, read on both sides of `action`, so this never asks the
///    stream for an element that was not produced. Asking for a fixed number
///    instead (see `collectExactly(_:from:)` below) turns any future
///    under-emission regression into an indefinite suspension rather than a
///    failing test — nothing ever finishes `outboundPackets`, deliberately so,
///    and Swift Testing applies no default per-test timeout. A hung CI run is a
///    strictly worse failure mode than a red one.
/// 2. **It restores exact-count assertions.** `#expect(response.count == 1)`
///    only means "exactly one" if the collection could have held more. Against
///    a fixed-count drain that assertion is tautological; against this one it
///    is a real claim again, and so is anything derived from the whole array
///    (`sent.reduce(0) { $0 + $1.payload.count }` and friends).
///
/// It is exact rather than probabilistic: `TCPConnection` is an actor that
/// yields synchronously, so "how many segments did this action emit" is fully
/// determined by the time `action`'s `await` returns. That also makes it the
/// only sound way to assert that some input draws *no* outbound segment at all
/// — `collectExactly(0, from:)` never calls `next()` and so proves nothing, and
/// racing one `next()` against a `Task.sleep` is actively destructive:
/// `AsyncStream.Iterator.next()` installs a cancellation handler that
/// *finishes the stream*, so the moment the timeout wins and the losing read is
/// cancelled, `outboundPackets` is terminated for the rest of the test and
/// every later read silently returns nothing.
///
/// **Precondition: the stream must be fully drained when this is called.** The
/// counter delta gives the right *count*, but the elements come off the head of
/// the stream, so an earlier undrained segment would be returned in place of
/// one of `action`'s own. Keeping that true is why this is `@discardableResult`:
/// tests wrap every call that drives a connection, including the ones whose
/// output they don't inspect, so the stream is always empty before the next
/// observation.
@discardableResult
func outboundSegments(
    from connection: TCPConnection,
    whileRunning action: () async -> Void
) async -> [TCPOutboundSegment] {
    let before = await connection.outboundSegmentsEmitted
    await action()
    let after = await connection.outboundSegmentsEmitted
    return await collectExactly(after - before, from: connection.outboundPackets)
}

/// `outboundSegments(from:whileRunning:)`'s receive-side twin: runs `action`
/// and returns exactly the chunks `connection` put on `inbound` while it ran.
///
/// Same construction, same guarantees, same precondition (the stream must be
/// drained when this is called), for the same reasons — see that function's
/// doc comment. It reads `inboundChunksEmitted` rather than
/// `outboundSegmentsEmitted` because the two streams are independent: a
/// segment can produce an outbound ACK and no inbound chunk (a duplicate
/// retransmission), an inbound chunk and no outbound segment (never, today,
/// since every data segment is ACKed — but nothing in the state machine ties
/// them), or one of each.
///
/// One difference worth stating explicitly: `inbound` *is* finished, at EOF
/// (the peer's FIN) and on an inbound RST, where `outboundPackets` never is.
/// That makes the counter delta a lower bound rather than an exact count in
/// exactly one situation — a `finish()` racing with elements this delta
/// covers — which cannot happen here, because both the yield and the finish
/// happen synchronously inside the same actor call `action` awaits.
/// `collectExactly` stops early on `nil` anyway, so a finished stream can
/// never turn this into a hang.
@discardableResult
func inboundChunks(
    from connection: TCPConnection,
    whileRunning action: () async -> Void
) async -> [[UInt8]] {
    let before = await connection.inboundChunksEmitted
    await action()
    let after = await connection.inboundChunksEmitted
    return await collectExactly(after - before, from: connection.inbound)
}

/// The `IPStack`-level counterpart of `outboundSegments(from:whileRunning:)`:
/// runs `action` and returns exactly the raw IP packets `stack` put on its
/// aggregate `outboundPackets` stream as a result — however many that turns
/// out to be, including none.
///
/// Same construction and the same two guarantees (can't hang, restores
/// exact-count assertions) as that function, but it earns them differently,
/// because `IPStack`'s stream is fed *asynchronously*. Each connection the
/// stack owns has a bridge `Task` forwarding that connection's segments onto
/// the aggregate stream, so unlike a `TCPConnection` action — which has
/// finished yielding by the time its `await` returns — an `IPStack` action can
/// return before a single one of its packets has reached `outboundPackets`.
/// A counter on `IPStack` recording what it has *forwarded* would therefore be
/// racy to read here.
///
/// `IPStack.outboundPacketsEmitted` avoids that by counting what the
/// connections *produced* rather than what the bridge has forwarded: it sums
/// each connection's own `outboundSegmentsEmitted`, every one of which is
/// exact and final by the time `action` returns. The delta is thus the precise
/// number of packets that are already committed to arrive, and `collectExactly`
/// below simply waits for the bridge tasks to deliver them — a wait that always
/// terminates, since the segments are sitting buffered in the connections'
/// streams already. A delta of zero calls `next()` zero times, which is what
/// makes "this input produced no outbound packet at all" a real assertion here
/// rather than a race against a timeout.
@discardableResult
func outboundPackets(
    from stack: IPStack,
    whileRunning action: () async -> Void
) async -> [[UInt8]] {
    let before = await stack.outboundPacketsEmitted
    await action()
    let after = await stack.outboundPacketsEmitted
    return await collectExactly(after - before, from: stack.outboundPackets)
}

/// `inboundChunks(from:whileRunning:)` flattened to a single byte array, for
/// the many assertions that care about the delivered byte *stream* and not
/// about where one chunk ended and the next began.
func inboundBytes(
    from connection: TCPConnection,
    whileRunning action: () async -> Void
) async -> [UInt8] {
    await inboundChunks(from: connection, whileRunning: action).flatMap { $0 }
}

/// Drains exactly `count` elements from an `AsyncStream`, for callers that
/// know precisely how many elements are already buffered. Each `next()` call
/// here returns immediately without real suspension as long as the producer
/// already yielded (synchronously) by the time this runs — true for every use
/// in this test target, since `TCPConnection`'s actor methods always finish
/// yielding before the `await` on them returns to the caller.
///
/// Prefer `outboundSegments(from:whileRunning:)` above, which derives `count`
/// from the connection itself. This is its implementation detail: passing a
/// count larger than what was actually produced suspends forever.
func collectExactly<Element>(_ count: Int, from stream: AsyncStream<Element>) async -> [Element] {
    var iterator = stream.makeAsyncIterator()
    var results: [Element] = []
    for _ in 0..<count {
        guard let next = await iterator.next() else { break }
        results.append(next)
    }
    return results
}
