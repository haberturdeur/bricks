# Transport primitives and ESP-NOW

Disnet lets network code use a common packet/address interface with either real
ESP-NOW hardware or a host simulator. A packet carries source, target, source
sequence number and payload bytes.

[`transport.hpp`](../include/bricks/disnet/transport.hpp) defines
`TransportPacket`, callback types, and the `Address`, `Transport` and `Router`
concepts. [`mac_address.hpp`](../include/bricks/disnet/mac_address.hpp) provides
the hardware address type, formatting and serialization.
[`esp_now.hpp`](../include/bricks/disnet/esp_now.hpp) adapts ESP-IDF radio APIs.
[`schwi_transport.hpp`](../test/support/schwi_transport.hpp) adapts simulated
broadcasts for protocol tests. The concepts check the API shape; they do not
promise reliable or ordered delivery.

The generic interface separates routing from radio calls so the same routing
logic can run under reproducible simulation. Commit `ebf9061` rewrote Disnet as
a generic mesh stack; `385da4e` split its transport primitives. Commit `a89b1d9`
records the requirement for streamable addresses. No additional owner rationale
for the precise concept boundaries is recorded.

[`esp_now_regression.cpp`](../test/esp_now_regression.cpp) checks the adapter with
host shims. That coverage cannot establish physical radio range, interference
or firmware timing. Host build/test entry point: `disnet/test/CMakeLists.txt`.
