# Transport primitives and ESP-NOW

Disnet lets network code use a common packet/address interface with either real
ESP-NOW hardware or a host simulator. A packet carries source, target, source
sequence number and payload bytes.

The [mixed-link mesh](mixed-link-mesh.md) adds a datagram adapter
seam, framed peer sessions, an ESP-NOW wrapper and Linux socket I/O. Its core and
host adapters are implemented; physical USB/Bluetooth drivers remain pending. The older `Transport` interface described below remains available.

[`transport.hpp`](../include/bricks/disnet/transport.hpp) defines
`TransportPacket`, callback types, and the `Address`, `Transport` and `Router`
concepts. [`mac_address.hpp`](../include/bricks/disnet/mac_address.hpp) provides
the hardware address type, formatting and serialization.
[`esp_now.hpp`](../include/bricks/disnet/esp_now.hpp) adapts ESP-IDF radio APIs.
[`schwi_transport.hpp`](../test/support/schwi_transport.hpp) adapts simulated
broadcasts for protocol tests. The concepts check the API shape; they do not
promise reliable or ordered delivery.

A received packet carries `rssi`, the signal strength of the last hop in dBm, when
the transport measures it: `EspNow` takes it from ESP-NOW's `rx_ctrl`, the Schwi
adapter from what the test passes to `handle_radio_receive`. `Flood` keeps it on a
delivered packet only when the packet came straight from its origin, since a relayed
packet's strength says nothing about how far the origin is. Packets a node
sends leave it empty.

**Raw path.** For the [mesh](mixed-link-mesh.md), `EspNow` also carries raw frames:
`broadcast_raw` sends a datagram as the whole ESP-NOW payload, up to
`max_raw_bytes` (1,470), and `register_raw_callback` receives each frame with
ESP-NOW's source MAC as the last hop and the `rx_ctrl` signal strength, without
allocating. While a raw callback is registered, framed receive is off; Flood and the
mesh never share a channel. `test::SchwiRadio` is the same raw radio on Schwi,
naming the last hop from Schwi's event.

**Payload size.** `EspNow::max_payload_size` is ESP-NOW v2's 1,470-byte frame
(`ESP_NOW_MAX_DATA_LEN_V2`) less the adapter's 16-byte header; a v1 peer, which
truncates or drops frames over 250 bytes, cannot take part. The Schwi adapter's
`max_payload_size` is the same 1,454 bytes, so a payload a test sends fits the board's
transport, and a `Flood` over either carries 1,447 bytes after its 7-byte header.
Schwi's ideal radio does not model airtime or size-dependent loss; its ns-3
backend does, for 802.11b at 1 Mbit/s.

The generic interface separates routing from radio calls so the same routing
logic can run under reproducible simulation. Commit `ebf9061` rewrote Disnet as
a generic mesh stack; `385da4e` split its transport primitives. Commit `a89b1d9`
records the requirement for streamable addresses. No additional owner rationale
for the precise concept boundaries is recorded.

[`esp_now_regression.cpp`](../test/esp_now_regression.cpp) checks the adapter with
host shims. That coverage cannot establish physical radio range, interference
or firmware timing. Host build/test entry point: `disnet/test/CMakeLists.txt`.
