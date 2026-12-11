# Browser and Android mesh clients

Status: browser client library implemented and host-tested; physical browser/Android
and firmware integration pending. Checked 2026-12-05.
The targets are **WebUSB, Web Serial, Web Bluetooth and Android**, as ways into the
[mesh](mixed-link-mesh.md). This establishes
Android as a target; it does not yet select a separate native APK over a browser
client. The implementation uses one dependency-free ES module library for desktop
and Android browsers. A separate [native raw NFC card utility](android-cards.md) now exists; native mesh transport packaging remains unimplemented.

## Platform paths

| Path | Platform constraint | Mesh role |
| --- | --- | --- |
| Web Serial | Prefer the native API where available. Chrome documents desktop support; The implemented Android USB path uses WebUSB directly, with CDC-ACM or explicit bulk endpoints, only when the device is accessible and not held by a built-in driver. | USB serial: `Usb`, cost 0. A Bluetooth-backed serial port uses its Bluetooth role instead. |
| WebUSB | Open the selected device, select its configuration and claim the correct interface before endpoint transfers. Device/interface availability must be tested on the actual OS and board. | `Usb`, cost 0. |
| Web Bluetooth | Browser is a BLE GATT client: characteristic writes and notifications, not a generic Bluetooth Classic serial endpoint. Chrome documents Android support. | `BluetoothPeer`, cost 1, or provisioned `BluetoothIntermediary`, cost 0. |
| Native Android, if needed | USB host endpoints or BLE GATT can implement the same protocol; native packaging is a separate choice. | Same roles and costs, without a new mesh protocol. |

Sources: [Chrome Web Serial](https://developer.chrome.com/docs/capabilities/serial),
[Chrome WebUSB](https://developer.chrome.com/docs/capabilities/usb),
[Chrome Web Bluetooth](https://developer.chrome.com/docs/capabilities/bluetooth),
[Android USB host](https://developer.android.com/develop/connectivity/usb/host).

Feature-detect each API; a browser name alone is not an availability guarantee.
Expose explicit connect actions: device/port choosers require a user gesture, and
WebUSB/Web Bluetooth require a secure context. Keep the hardware connection
separate from the UI so permission denial, unplug and device-selection cancellation
can close only that attachment. See the Chrome API guides above.

## One protocol, several adapters

The dependency-free [browser module](../web/README.md) implements a single-attachment
leaf station. It has its own ID and exchanges routed packets with the abstract mesh;
the attached C++ device performs forwarding. It does not forward transit traffic or
bridge multiple browser attachments. This keeps browser suspension out of the
network's forwarding path; it is an implementation choice.

[`protocol.js`](../web/src/protocol.js) matches
[`mesh_protocol.hpp`](../include/bricks/disnet/mesh_protocol.hpp) and
[`stream_protocol.hpp`](../include/bricks/disnet/stream_protocol.hpp): v2/Profile-1,
40-byte headers, 184-byte payloads, little-endian fields, escaped stream records and
CRC32C. Boot/session nonces use `BigInt`, including values above JavaScript's exact
integer range. The stream decoder bounds decoded records to 256 bytes, retains at most 514 raw
candidate bytes for console diagnostics, and resynchronizes at a frame delimiter
after corruption or overflow.

[`Session`](../web/src/session.js) matches the C++
[`StreamLink`](../include/bricks/disnet/stream_link.hpp) Hello/Confirm admission,
nonce binding and control-record priority. Roles must match the peer's provisioned
Hello role. Both confirmations and completion of the local Hello/Confirm writes are
required before readiness. Hello/Confirm retry after one second; admission and idle
receive deadlines are six seconds, heartbeat interval two seconds, and a pending
write expires after two seconds. There is one outstanding framed write and four
received datagrams. The browser checks deadlines **before** accepting new bytes so
buffered data after a long page suspension cannot revive an expired session.

[`MeshClient`](../web/src/client.js) owns the transport and session, automatically
polls every 20 ms, and exposes `connect`, `disconnect`, `send`, `ready`, `writable`,
`peer`, and counters. `autoPoll: false` plus an injected monotonic clock supports
explicit polling and deterministic tests. `connect` takes an already-opened
transport and emits `state` events (`connecting`, `ready`, `disconnected`). Await
`disconnect` before opening another transport; it invalidates callbacks immediately
and then awaits platform cleanup. Late I/O completion from an old attachment cannot
change its replacement. Opening device choosers is always the caller's explicit
user action, never an automatic reconnect.

`send` copies a `Uint8Array` of at most 184 bytes and returns `Queued`, `Busy`,
`NotReady`, `TooLarge` or `Exhausted`; invalid options throw. `Queued` confirms only
local admission. Four datagrams may wait behind the one active session write, and
queued work expires after two seconds or is discarded on disconnect. Control traffic
gets the next free write slot. Sequence numbers are preserved across reconnects;
32-bit exhaustion fails closed. A new client gets a fresh boot nonce; automatic
epoch rollover is not implemented. Default scope is `Neighborhood`; `LocalExchange`
and `Mesh` retain the C++ definitions and cost limits. Self-addressed sends deliver
locally after admission.

Ingress charges the agreed role once: Ethernet 2, USB 0, Bluetooth peer 1,
Bluetooth intermediary 0. `message` events contain application data;
`neighborhood` events independently contain evidence from Neighborhood/LocalExchange
packets with accumulated cost at most 1. Mesh-scope traffic is never neighborhood
evidence. Ethernet-first then USB delivery can add evidence without executing the
application data twice. Both event details include origin, boot, sequence, target,
scope, cost, physical hops, payload and receive time. Domain, scope, physical-hop,
identity and direct-peer boot checks precede delivery. A 128-entry FIFO cache compares
exact immutable packet bytes and remembers data/evidence delivery; duplicate
suppression ends at eviction. The leaf needs no forwarding path-dominance table.
Its cache survives reconnects. Transit packets are not delivered to the application.

Provision a unique six-byte station ID per participant. `loadStationId` is a
convenience that stores a locally administered random ID in origin-local storage;
it is not network-wide enrollment. Storage failure is reported, not silently replaced
with a different identity. Only one active client/tab may use that ID: tabs share
storage and this library does not acquire a cross-tab lock. Clearing storage or using
another origin changes the helper's ID. Session nonces refresh on each connect;
station and boot identity remain stable for the client object's lifetime. Hello and
CRC provide compatibility/integrity checks, not authentication or encryption.

## Browser transports

[`transports.js`](../web/src/transports.js) provides feature detection, `request*`
chooser helpers and `open*` functions for previously authorized objects. Every
adapter owns its opened connection, serializes writes, rejects overlapping writes,
and reports disconnect/error to the client. API permission errors propagate to the
caller. All adapters carry the same framed byte stream.

- **Web Serial:** `requestSerial` / `openSerial` use a readable/writable stream,
  default 115200 baud and a 4096-byte buffer, releasing reader/writer locks on close.
  USB-backed ports require role USB. A Bluetooth-backed serial port must explicitly
  select a Bluetooth role; the API name does not determine cost.
- **WebUSB:** `requestUsb` / `openUsb` select configuration, claim interfaces and use
  bulk IN/OUT. Automatic CDC-ACM selection requires exactly one communication and
  one data interface with unambiguous endpoints. It sets 8N1 line coding and DTR
  (default control lines 1; configurable). Ambiguous/vendor devices require explicit
  `configurationValue`, `interfaceNumber`, `alternateSetting`, `inEndpoint` and
  `outEndpoint` as needed. `cdc: true` additionally requires `controlInterface`.
  Non-CDC bulk profiles receive no invented vendor setup. Partial OUT transfers
  resume at the written offset; stalls and zero progress close the connection.
  CP210x/CH340-specific initialization is not implemented.
- **Web Bluetooth:** `requestBluetooth` / `openBluetooth` use BLE GATT, not Classic
  RFCOMM. Default role is `BluetoothPeer`; `BluetoothIntermediary` must also be
  configured on the device. Writes require response and run sequentially in
  conservative 20-byte chunks (`chunkBytes` configurable up to 512 when supported).
  Notifications/indications feed the stream decoder regardless of record boundaries.
  Up to 4096 notification bytes may wait before the client starts; overflow closes
  the connection. Disconnect removes listeners and disconnects GATT.

The default Disnet GATT profile is:

| Item | UUID | Device behavior |
| --- | --- | --- |
| Service | `a2d8d0c0-6c8b-4fa8-9d1c-31b7b7856e10` | Disnet Profile-1 stream |
| Write | `a2d8d0c1-6c8b-4fa8-9d1c-31b7b7856e10` | Client-to-device, write with response |
| Notify | `a2d8d0c2-6c8b-4fa8-9d1c-31b7b7856e10` | Device-to-client notifications or indications |

These are newly assigned application UUIDs, not an existing board service. A custom
`profile: { service, write, notify }` may select another firmware implementation of
the identical byte-stream contract. The firmware service is **not implemented**.
Measure whether a maximum fragmented BLE record completes within the two-second
write deadline on actual devices; host doubles cannot establish throughput.

## Current board constraint

A board's firmware typically selects
`CONFIG_ESP_CONSOLE_USB_SERIAL_JTAG`. ESP32-C3's USB Serial/JTAG peripheral is fixed
hardware providing serial and JTAG, unlike programmable USB-OTG hardware. Do not
plan an arbitrary vendor-specific WebUSB interface on that peripheral.
[Espressif USB Serial/JTAG guide](https://docs.espressif.com/projects/esp-idf/en/release-v5.4/esp32c3/api-guides/usb-serial-jtag-console.html)

Hardware bring-up must verify the existing serial interface on desktop Web Serial and the
specific Android phone/browser combination through WebUSB or the serial polyfill.
If Android cannot claim it, that is a platform/driver constraint, not something the
mesh codec fixes. A native USB-host adapter or different USB hardware is then a
candidate. The current console also emits text: give mesh bytes exclusive use of
the serial data path and move console output elsewhere, or integrate the implemented [console-sharing layer](console-sharing.md).
`StreamLink` console mode serializes logs and frames through one writer; arbitrary
external console writers can still corrupt frames; see the [wire contract](mixed-link-mesh.md#wire-contract-and-compatibility).

## Lifecycle and native Android option

Treat the browser as a reconnecting participant. Pages can be frozen or discarded;
a browser client therefore cannot promise uninterrupted two-second heartbeats or
six-second session liveness. `bindPageLifecycle` disconnects on page `freeze` or `pagehide`; its returned function
removes those listeners. The session deadline also rejects stale data after a long
pause when no lifecycle event was delivered. Reconnect discards old transport queues
and re-admits with fresh nonces while preserving station identity. The library does
not promise background or screen-locked operation.
[Chrome page lifecycle](https://developer.chrome.com/docs/web-platform/page-lifecycle-api)

If a native Android client is chosen, detect USB host capability and obtain device
permission before opening interfaces. BLE discovery/connection on Android 12+
requires the applicable runtime permissions (`BLUETOOTH_SCAN`/`BLUETOOTH_CONNECT`).
Background connection maintenance needs a deliberate companion/foreground-service
strategy; process death still closes a BLE connection. These are native-client
requirements, not extra browser permissions.
[Android USB host](https://developer.android.com/develop/connectivity/usb/host),
[Bluetooth permissions](https://developer.android.com/develop/connectivity/bluetooth/bt-permissions),
[BLE background operation](https://developer.android.com/develop/connectivity/bluetooth/ble/background).

Before shipping, test actual desktop and Android devices: USB interface ownership,
permission denial, partial transfers, BLE chunking/backpressure, disconnect/reconnect,
screen lock/page suspension and station identity persistence. No physical browser/Android or board interoperability has been demonstrated yet.

## Validation and remaining work

Run `npm --prefix disnet/web test` (Node 22+, POSIX host, C++20 compiler). The
[tests](../web/test/) exercise CRC/framing at every split, bounded malformed input,
admission/heartbeat/deadlines, stale nonces, bounded queues, duplicate data versus
cheaper neighborhood evidence, all four role costs, lifecycle cleanup, late I/O,
chooser cancellation, serial locks, CDC setup, partial USB writes, GATT fragmentation,
notification offsets and setup failures. The
[C++ peer](../web/test/peer.cpp) independently produces byte-for-byte codec vectors
and runs real `StreamLink`/`Mesh` sessions over pipes, echoing maximum-size escaped
payloads with each permanent-link role. Browser API doubles test adapter behavior;
they do not prove browser/OS API availability.

Remaining integration is explicit: firmware binary USB ownership, the BLE GATT
service, real desktop/Android permission and throughput checks,
a user-facing connect screen, and optional native Android packaging. The
library is version 0.2.0; the mesh wire version remains 2/Profile-1.

The optional [console-sharing extension](console-sharing.md) adds `log` events
with byte chunks, a `framed` flag and receive time. These diagnostics are separate
from application data and neighborhood evidence. Firmware routing of ESP logging,
stdout/stderr and the existing serial command reader remains pending.
