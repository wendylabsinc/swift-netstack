# swift-netstack

A pure-Swift, dependency-free userspace TCP/IP stack: IPv4, TCP (RFC 793,
plus RFC 6298/5681/2018/7323 retransmission/congestion/SACK/window-scaling),
and UDP header parsing/serialization.

`WendyNetStack` has no external dependencies — not even Foundation. It parses
and builds raw IP packets and drives TCP connection state machines, but
performs no I/O itself: callers hand it raw packets and drain outbound
packets from an `AsyncStream`. This is what makes it embeddable anywhere raw
packets are available without a kernel-level TCP/IP stack — for example, atop
`NEPacketTunnelProvider`'s `packetFlow`, which is exactly what it was built
for as the transport layer of [WendyOS Companion][wendy-companion]'s Mesh VPN.

[wendy-companion]: https://github.com/wendylabsinc/wendy-companion-ios

## Usage

```swift
import WendyNetStack

let stack = IPStack()

// Feed raw IP packets in (e.g. from a packet-tunnel's inbound flow):
await stack.receive(rawIPPacket)

// Drain every packet the stack produces in response — SYN-ACKs,
// retransmissions, data, FINs — from one place:
for await packet in stack.outboundPackets {
    // hand `packet` to whatever moves raw IP packets on your behalf
}
```

`IPStack` dispatches inbound packets to a `TCPConnection` per 4-tuple
(creating one on an unseen inbound SYN) or to the UDP datagram handler you
register via `onDatagram`. See the doc comments on `IPStack` and
`TCPConnection` for the full API.

## Design

- **No I/O.** Every type in this package is pure: it parses bytes, drives a
  state machine, and produces bytes. Nothing here opens a socket or touches
  the network directly — that's the caller's job.
- **Outbound effects are a stream, not a return value.** Every packet a
  `TCPConnection` or `IPStack` produces — SYN-ACKs, ACKs, retransmissions,
  RSTs, FINs — leaves through a single `AsyncStream`, in the order the state
  machine produced it, closer to `NIOAsyncChannel`'s outbound half than to a
  request/response API. A caller can never silently drop one by ignoring a
  return value.
- **RFC-compliant where it matters.** The TCP state machine follows RFC 793's
  connection/close/abort sequences and segment-acceptability rules, with
  RFC 6298 (retransmission timing), RFC 5681 (congestion control),
  RFC 2018 (SACK), and RFC 7323 (window scaling) layered on top.

## Testing

```
swift test
```
