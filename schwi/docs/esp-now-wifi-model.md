# ESP-NOW over the original ns-3 Wi-Fi stack

Research date: 2026-12-02. Sources: Espressif's ESP32 guide and ns-3.44 source,
also inspected locally at `/tmp/schwi-ns3-3.44`.

## Wire representation

ESP-NOW uses vendor-specific Wi-Fi action frames; its documented default PHY rate
is 1 Mbps. Unencrypted broadcast is the scope matching Schwi's current API.
Multicast encryption is unsupported. MAC ToDS/FromDS are zero, address 1 is the
destination, address 2 the source, address 3 broadcast.

| Part | Bytes |
| --- | --- |
| MAC management action header | 24 |
| Category | `7f` |
| Outer Espressif OUI | `18 fe 34` |
| Random value | 4 |
| One or more vendor IEs | See below |
| FCS | 4, supplied by the Wi-Fi stack |

Each IE is `dd length 18 fe 34 04 flags body`. Length counts the five bytes after
the length field plus body. Body is at most 250 bytes. Flags have version in bits
3–0; v1 reserves 7–4; v2 reserves 7–5 and uses bit 4 for “More data”. Thus v1 uses
`01`; v2 uses `12` for continued IEs and `02` for the final IE. Payload maxima are
250 bytes for v1 and 1470 for v2. Multiple IEs occupy **one** action frame.
[Espressif frame format](https://docs.espressif.com/projects/esp-idf/en/stable/esp32/api-reference/network/esp_now.html#frame-format)

For example, one-byte v1 payload `aa` gives this action body (random bytes shown
as `rr`):

```text
7f 18 fe 34 rr rr rr rr dd 06 18 fe 34 04 01 aa
```

IE splitting/reassembly is ESP-NOW serialization, not separate MPDUs or 802.11
fragmentation. Do not insert LLC/SNAP or an ordinary data-frame header. A
`WifiActionHeader` is unnecessary: its generic category/action layout would need
care to avoid consuming the first OUI byte as an action code.

The upstream Wi-Fi trailer contributes four FCS bytes to airtime but serializes a
zero placeholder rather than a computed hardware CRC. Captures validate modeled
headers and action bodies; they are not ready for injection into real hardware.
[Upstream trailer implementation](https://github.com/nsnam/ns-3-dev-git/blob/ns-3.44/src/wifi/model/wifi-mac-trailer.cc)

## Minimal ns-3.44 integration

Use a small `AdhocWifiMac` subclass. Construct a `WifiMacHeader` with action subtype
and the addresses above; place the serialized body in a `Packet`; construct a
`WifiMpdu`; submit through `GetTxop()->Queue(mpdu)`. Keep the original queue,
channel access, frame exchange, and PHY implementations. `Txop::Queue` enqueues
and requests channel access; `FrameExchangeManager` accepts management MPDUs.
[Txop source](https://github.com/nsnam/ns-3-dev-git/blob/ns-3.44/src/wifi/model/txop.cc),
[frame exchange source](https://github.com/nsnam/ns-3-dev-git/blob/ns-3.44/src/wifi/model/frame-exchange-manager.cc)

Override `Receive(Ptr<const WifiMpdu>, uint8_t)` and intercept action frames before
base handling. Validate the outer category/OUI and every IE's length, OUI, type,
version and continuation fields; expose only a completely decoded ESP-NOW body.
`AdhocWifiMac::Receive` is private, so a subclass cannot call it directly; the
protected `WifiMac::Receive` is a possible fallback when only management reception
is needed. The base drops management frames; it does not deliver ESP-NOW bodies.
[Adhoc MAC source](https://github.com/nsnam/ns-3-dev-git/blob/ns-3.44/src/wifi/model/adhoc-wifi-mac.cc),
[Adhoc MAC declaration](https://github.com/nsnam/ns-3-dev-git/blob/ns-3.44/src/wifi/model/adhoc-wifi-mac.h),
[base MAC source](https://github.com/nsnam/ns-3-dev-git/blob/ns-3.44/src/wifi/model/wifi-mac.cc)

For ordinary group-addressed frames the default acknowledgment manager chooses
`WifiNoAck`. Management reception schedules an ACK only when addressed individually
to the receiver. This gives broadcast no receiver ACK or ACK-driven retries;
application acknowledgments remain application traffic.
[ack manager](https://github.com/nsnam/ns-3-dev-git/blob/ns-3.44/src/wifi/model/wifi-default-ack-manager.cc),
[management reception](https://github.com/nsnam/ns-3-dev-git/blob/ns-3.44/src/wifi/model/frame-exchange-manager.cc)

Management transmission selects the lowest basic rate, falling back to the default
mode. Configuring `ConstantRateWifiManager::DataMode` alone does not force its
rate. Start with 802.11b and verify the actual transmitted vector is
`DsssRate1Mbps`, including preamble choice.
[station manager](https://github.com/nsnam/ns-3-dev-git/blob/ns-3.44/src/wifi/model/wifi-remote-station-manager.cc)

## Accuracy boundary

This reuses ns-3 Wi-Fi contention, airtime, interference and reception instead of
recreating them. It is an ESP-NOW frame adapter over that model, not an emulator
of Espressif's driver. Espressif publishes its Wi-Fi RF stack as binary libraries;
the referenced public API documentation does not establish exact internal queue,
contention, scheduling or retry settings. Treat these settings as configurable
model assumptions and validate against captures and board measurements.
[Espressif Wi-Fi libraries](https://github.com/espressif/esp32-wifi-lib)

Use v2 when matching this repository's `disnet` ESP-NOW payload limit; retain an
explicit v1 option if modeling older firmware. Keep the existing Schwi radio
default and raw ns-3 PHY reference path. Adapter tests must cover actual action
header/body bytes, 250/251/1470-byte boundaries, no broadcast ACK, observed PHY
rate, and behavior under competing transmissions. Claims of unchanged upstream
implementation concern the Wi-Fi engine; the new adapter still requires testing.

## Validation checked on 2026-12-02

The ns-3-enabled build passes all eight suites; the dependency-free build passes
all six. The integration suite captures original Wi-Fi transmit traces and checks
actual action headers, v1/v2 vendor elements, payload limits, the 1 Mbps long
preamble, and absence of broadcast ACKs/retries.

Four independent fixtures run the ordinary upstream event loop and reproduce
the adapter's transmission schedule, sequence numbers and action bodies (opaque
random bytes excluded), as well as receiver timestamps, sources and payloads.
They cover visible/hidden senders and requests separated by zero or 100 microseconds.
The repeated contention case delivers 40/40 carrier-visible frames and 20/40
hidden-terminal frames for the fixed tested seed/profile; these are scenario
results, not measured ESP32 delivery probabilities.

The constrained MAC queue regression accounts for ten requests as one delivery
and nine local drops. ns-3.44 can reject an incoming management frame without
emitting `DropBeforeEnqueue`, and `Txop::Queue` ignores the return value. The
adapter observes whether the submitted MPDU remains queued immediately after
that call and reports otherwise missing rejection, with scoped suppression of
duplicate native reports. It does not change upstream queue or timing policy.

AddressSanitizer/UndefinedBehaviorSanitizer pass all eight suites for the
instrumented Schwi/adapter code; installed ns-3 libraries are not instrumented.
Leak detection is disabled because LeakSanitizer cannot operate in this terminal's
tracing environment. Independent reviews of framing, MAC/PHY wiring, clocks,
lifecycle and queue-drop reporting found no unresolved issues.
