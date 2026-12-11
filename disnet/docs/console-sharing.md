# Sharing a console with a mesh session

Status: C++ console/session layer and browser events implemented and host-tested.
Physical Android tests remain pending.

Ordinary console output is preserved until mesh admission; then logs and mesh records
are multiplexed through one writer, without removing USB debugging.
This avoids requiring a second programmable USB interface on ESP32-C3. Boot/panic
output remains potentially unframed. A logging hook alone is insufficient: ordinary
`printf` output must also pass through the same writer.

## Session behavior

[`StreamLink::Config::console`](../include/bricks/disnet/stream_link.hpp) opts into
console sharing; its default is false, preserving existing socket/stream behavior.
A console-mode endpoint waits silently for a compatible client Hello. It emits no
periodic binary Hello and does not time out merely because a normal terminal is
attached. A client initiates the normal v2/Profile-1 Hello/Confirm exchange. From the
first compatible Hello, admission has the usual six-second timeout.

`console_write(bytes, now)` accepts up to 224 diagnostic bytes into the same single
TX buffer used by control and mesh records. It returns Accepted, Busy or Down and
performs no platform I/O itself. Before admission, bytes are sent unchanged. After
admission, they are sent as a Log record bound to the current session nonces. A
partially written unit finishes before the next unit starts, including when
admission completes during a plain-text write. Control records have priority.

On session failure/expiry, console mode resets session state and nonces but does
not call `ByteStream::close`. It resumes plain logging if the underlying stream is
still connected and waits for another Hello. An already-partial frame may be
truncated at failure; it is not replayed into the next session. A physical disconnect
still requires the platform adapter to report disconnection and a new connection
generation. Console mode changes no USB descriptors, interfaces, boot configuration
or debugging settings.

This mode does not dispatch shell commands. Firmware must give the shared input
path a single owner and explicitly separate console commands from framed bytes;
feeding binary frames to a line-command reader is not supported.

## Log record and browser events

Stream record kind **6: Log** has body:

```
sender session nonce:u64 | receiver session nonce:u64 | diagnostic bytes:1..224
```

It uses the same escaping, length and CRC32C as other records. It is local to the
attachment, never routed or interpreted as application data.
The additive kind does not change mesh version 2/Profile-1. Older receivers ignore
unknown kinds, so log display requires the updated browser client; no capability
negotiation or delivery guarantee is implied. Log emission is currently a C++
console-to-browser facility, not a remote command or browser-to-device log API.

[`Session`](../web/src/session.js) validates admission and both nonces before
accepting framed logs. Logs do not refresh heartbeat liveness. An eight-entry log
receive queue bounds diagnostics independently of the four mesh receive slots;
`stats.logOverflow` counts dropped diagnostic bytes. `MeshClient` emits a `log`
event with `{ bytes: Uint8Array, framed: boolean, receivedAt: number }`. It does not
emit a mesh `message` or `neighborhood` event for a log.

[`RecordDecoder`](../web/src/protocol.js) additionally surfaces non-frame bytes,
including ordinary boot text and rejected-frame content, as `framed: false` logs.
This is best-effort diagnostic output, not authenticated text: a corrupt binary
record may appear here too, literal delimiter bytes may be lost, and a short
ambiguous prefix may remain buffered until further input identifies it. The bounded
parser resumes at a delimiter. Panic text injected into a mesh frame can still
lose that frame; diagnostic recovery does not repair it. Once a session has expired,
its closed browser client no longer displays incoming text until explicitly reopened.

Applications can decode bytes incrementally with `TextDecoder` (reset it on
reconnect) and render them as text, not HTML. Fragments are not necessarily complete
lines or UTF-8 characters. Keeping framed and unframed decoder state separate avoids
a broken frame prefix affecting the decoding of a valid log.

## One firmware writer

[`ConsoleWriter`](../include/bricks/disnet/console_writer.hpp) provides the bounded
handoff from logging tasks to the polling thread. `write(bytes, now)` copies bytes
under a mutex into eight slots of at most 224 bytes each, preserving order within
and across calls. It returns the accepted byte count; overflow is counted in
`dropped_bytes`. Individual large writes may be partially accepted. This hook does
no USB I/O and waits only for the short queue lock. It is not ISR/panic-safe.

The main loop calls in this order:

```cpp
link.poll(now);      // read, admission, control, and partial TX progress
mesh.poll(now, on_message);
console.poll(link, now); // stage diagnostics only after mesh scheduling
```

This gives control and mesh traffic the available TX slot before logs. Old queued
diagnostics expire after two seconds (`expired_bytes`); log floods cannot allocate
unbounded memory. Heavy mesh traffic can starve logs intentionally. `console_write`
only stages bytes, so ConsoleWriter never performs physical I/O under its lock.
All StreamLink calls remain on one polling thread; only the ConsoleWriter producer
entry point and stats accessor support other tasks.

The firmware integration must route **all ordinary output** (ESP logging, stdout,
stderr, and direct console writers) to this owner and ensure only its ByteStream
adapter writes the physical serial data path. ROM, bootloader and emergency panic
output may bypass it; reset starts in ordinary console mode. Do not enable mesh on a serial path until both
output ownership and input command demultiplexing have been integrated. JTAG
coexistence and host serial-port ownership still require hardware verification.

## Evidence

[`console_tests.cpp`](../test/console_tests.cpp) verifies silence during idle console
use, raw logs, passive admission, single-byte partial writes, noninterleaving,
legacy unknown-kind behavior, timeout without closing the raw device, queue bounds,
expiration and re-admission. Browser tests check raw boot/panic bytes across every
input split, stale nonces, log queue overflow and heartbeat independence. The real
[C++ pipe peer](../web/test/peer.cpp) sends framed logs alongside maximum mesh payloads
to the JavaScript client for all permanent-link roles. These are host tests, not
ESP logging, USB driver or panic-handler validation.

## Bench inspection, 2026-12-05

A benchd lease provided an ESP32-C3 revision v0.4 with 4 MiB embedded XMC flash,
USB VID:PID `303a:1001`, product `USB JTAG/serial debug unit`. The USB descriptors
read through the leased serial device identify:

| Interface | Class | Endpoints | Host driver |
| --- | --- | --- | --- |
| 0 | CDC communication (02/02) | interrupt IN 0x82, 64 bytes | cdc_acm |
| 1 | CDC data (0a/02) | bulk IN 0x81 and OUT 0x01, 64 bytes | cdc_acm |
| 2 | Vendor-specific (ff/ff/01), JTAG function | bulk IN 0x83 and OUT 0x02, 64 bytes | none reported |

This confirms the serial pair and separate vendor interface exist. It does not
prove WebUSB can claim the CDC interfaces while the OS driver owns them, nor that
OpenOCD can access the JTAG interface concurrently through this benchd lease.

Serial control lines matter even without firmware changes. PySerial opening with
DTR=false/RTS=false was followed by `USB_UART_CHIP_RESET` boot output and subsecond
application uptime. A subsequent controlled run with DTR=true/RTS=false reported
uptimes 29765, 32765 and 35765 ms, including a close/reopen before the last sample.
Thus this tested reopen preserved execution. This supports the WebUSB adapter's
existing DTR-only default; native Web Serial and other OS/board combinations remain
unverified. Do not infer reset-free access merely from leaving USB descriptors alone.

The [standalone fixture](../test/usb-console-firmware/README.md) builds with ESP-IDF
v6.1 (210064-byte application at this inspection).

## Hardware run, 2026-12-06

The fixture was installed in the factory application partition of an ESP32-C3. The Node browser
client connected through the Python serial bridge and real native USB peripheral.
All 100 echoed 184-byte payloads matched (wire version 2, before the 1,447-byte limit; not rerun since). There
were 58 framed ESP log records. Median round-trip time was 100.12 ms and maximum
100.35 ms, including the bridge's 100 ms read batching; these are not raw USB
latency measurements. Malformed input recovered, heartbeat liveness continued,
timeout returned to plain logging, and re-admission preserved the device boot nonce.

This proves the fixture's ESP_LOGI hook/USB/session behavior;
an application's stdout/command integration, browser API permissions, Android USB, BLE and
simultaneous JTAG remain untested. Benchd ended two leases during USB resets;
new claims were acquired before further access.
