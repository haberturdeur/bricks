# Disnet

[Feature behaviour and design rationale](docs/README.md).

Low-level message transport and mesh-routing primitives.

The current tree provides:

- a transport packet type carrying source, target, source sequence number, and payload
- C++20 concepts for validating transport and router implementations
- a flooding router with TTL and duplicate suppression
- an HWMP-style mesh router with:
  - reactive route discovery (PREQ/PREP)
  - optional proactive/root announcements
  - route invalidation and PERR propagation
  - pending packet queuing while routes are being discovered
- an ESP-NOW transport adapter
- a [weighted mixed-link mesh](docs/mixed-link-mesh.md), with scoped
  delivery, bounded forwarding, stream peer sessions, an ESP-NOW wrapper and Linux
  sockets; physical USB/Bluetooth drivers are pending

- a dependency-free [browser station client](web/README.md) with Web Serial, WebUSB
  and Web Bluetooth adapters; see [Android constraints](docs/browser-android.md)

- a standalone [Android raw NFC card utility](android/README.md) with verified
  writes to MIFARE Ultralight user pages 4–15

## Test status

Host-side tests live under `disnet/test` and currently cover:

- HWMP frame protocol encoding/handling
- route lifecycle behavior
- error and duplicate handling
- reactive and root behavior in `schwi` simulations
- ESP-NOW and HWMP regression checks
- weighted mesh topologies, framing, admission, reconnects, congestion limits,
  shared-radio forwarding and real local socket/TCP sessions

Browser/session tests and C++ interoperability checks run with
`npm --prefix disnet/web test`; see the [browser client README](web/README.md).
