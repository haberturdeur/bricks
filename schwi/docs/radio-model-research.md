# Optional ns-3 radio integration

Research started 2026-12-01; integration checked 2026-12-02. Build and usage
instructions are in [the README](../README.md#optional-ns-3-radio-backend).

## Recommendation

Use the original ns-3 Wi-Fi MAC and PHY through an optional ESP-NOW frame adapter,
not just its propagation equations. The requested fidelity is channel access,
packet airtime, collisions, and interference. The `SCHWI_WITH_NS3` option defaults
to off and the adapter has a separate header and target, `bricks::schwi_ns3`. Ordinary builds
need no ns-3 installation. The supported upstream release is pinned to 3.44.

This preserves two useful properties: existing simulations retain their behavior,
and the selected upstream Wi-Fi engine executes unchanged. It does **not** by
itself prove the adapter correct or establish accuracy against real hardware.

## What Schwi's default radio models

[`RadioConfig`](../include/bricks/schwi/core.hpp) supplies a distance-to-RSSI callback,
a receiver threshold, and a fixed delivery delay. `_broadcast` evaluates each
positioned receiver independently at send time. The default RSSI is
`-30 - 20*log10(max(distance, 1))`, already a log-distance curve with exponent two.
Replacing this with another implementation of the same equation would add little.
This default path does not represent airtime, overlapping transmissions, channel
contention, or decoding errors dependent on packet size. It remains available
unchanged when no backend factory is configured.

## Why a propagation-only adapter is insufficient

ns-3 separates propagation loss from propagation delay. Its propagation module
includes Friis, log-distance, and fading models; models can be chained.
These are received-power calculations, distinct from the Wi-Fi PHY's reception
decision. [Propagation model documentation](https://www.nsnam.org/docs/models/html/propagation.html)

The upstream interface is
`PropagationLossModel::CalcRxPower(txPowerDbm, sourceMobility, targetMobility)`;
`AssignStreams` explicitly assigns random streams, including chained models.
[ns-3.44 propagation API](https://raw.githubusercontent.com/nsnam/ns-3-dev-git/ns-3.44/src/propagation/model/propagation-loss-model.h)

For distance-only models, a wrapper could use two `ConstantPositionMobilityModel`
objects at zero and the supplied distance, then return the upstream result from
Schwi's existing callback. This is an engineering inference from that API.
It would still leave Schwi's hard reception threshold in charge of delivery.
That does not provide collision or interference fidelity. Propagation remains
one part of the full PHY backend; frequency must match the configured channel,
and upstream defaults are not automatically an ESP32 profile.

Do not advertise support for every `PropagationLossModel` through that distance-only
wrapper. General models may require real link identity, positions, node metadata,
or ns-3 time. For example, Jakes caches separate processes by mobility-object pair.
Such support needs a richer Schwi link-context interface and deliberate clock
synchronization. [Upstream Jakes implementation](https://raw.githubusercontent.com/nsnam/ns-3-dev-git/ns-3.44/src/propagation/model/jakes-propagation-loss-model.cc)

ns-3 supports external CMake consumers through `find_package(ns3)` and exported
targets. Names vary with release: older documentation uses `ns3::libmodule`, while
3.44 uses `ns3::module`. Confirm the chosen installation's targets in a build test.
[3.44 CMake manual](https://www2.nsnam.org/docs/release/3.44/manual/html/working-with-cmake.html),
[3.39 CMake manual](https://www.nsnam.org/docs/release/3.39/manual/ns-3-manual.pdf)

## Implemented approach: ESP-NOW frames over the original Wi-Fi stack

Full PHY fidelity needs more than received power. ns-3 uses modulation-specific
error models and tracks overlapping signals over time to compute SINR and frame
success. Its documented error models assume AWGN and do not model every hardware
effect. [Wi-Fi design](https://www.nsnam.org/docs/models/html/wifi-design.html)

For the repository's ESP-NOW transport, choose a profile matching actual firmware
settings. Espressif documents vendor-specific Wi-Fi action frames and a default
rate of 1 Mbps. That points toward the DSSS 1 Mbps model rather than blindly
selecting modern OFDM error tables; this is a modeling inference, not an assertion
of exact ESP32 behavior. [Espressif ESP-NOW guide](https://docs.espressif.com/projects/esp-idf/en/stable/esp32/api-reference/network/esp_now.html)

The default `Ns3RadioMode::EspNow` serializes actual unencrypted ESP-NOW vendor
action frames, with v2 as the default. V1 supports 250-byte payloads; v2 supports
1470 bytes, splitting the body into vendor information elements of at most 250
bytes inside one management action MPDU. It submits the MPDU through upstream
`Txop` so that the original Wi-Fi queue, DCF collision avoidance/backoff, frame
exchange, and PHY operate on the frame. The adapter intercepts and validates
received ESP-NOW bodies before passing application payloads to Schwi. See
[the ESP-NOW/Wi-Fi model notes](esp-now-wifi-model.md) for wire bytes and the
upstream integration points.

The PHY uses `YansWifiPhy` with a 2.4 GHz, 802.11b, 1 Mbps profile and links
the installed upstream implementation. Schwi merges pending ns-3 events with its
own queue. Application events win equal timestamps. Radio events run one at a
time through an override of `DefaultSimulatorImpl::PreEventHook` that stops the
upstream run loop after the current event; the PHY implementation is not patched.
This allows application feedback, partial runs, and movement without letting one
simulator run past work pending in the other.
[Upstream simulator hook](https://raw.githubusercontent.com/nsnam/ns-3-dev-git/ns-3.44/src/core/model/simulator-impl.h),
[upstream run loop](https://raw.githubusercontent.com/nsnam/ns-3-dev-git/ns-3.44/src/core/model/default-simulator-impl.cc)

Broadcasts use upstream channel sensing and random backoff. Carrier-visible
senders can defer when they sense a transmission already in progress; hidden
senders can still collide at a shared receiver. Exactly simultaneous access to
an idle channel can still collide even with visible senders. Group-addressed frames
have no receiver ACK or ACK-driven retries. This is a frame adapter over ns-3's
Wi-Fi model, not Espressif's binary driver or a board emulator: hardware-specific
queue, contention, and scheduling settings remain model assumptions.

The explicit `Ns3RadioMode::PhyOnly` option retains controlled raw-PHY experiments
without carrier sensing/backoff. Only this mode uses synthetic
`frame_overhead_bytes` and local FIFO serialization. Neither mode models
adjacent-channel interference or non-Wi-Fi sources; those require a Spectrum-based
profile.

The process-global ns-3 simulator is exclusively owned by one backend at a time.
Destroy that simulation before creating another ns-3-backed simulation. Explicit
stream assignment and setup order provide reproducibility without consuming
Schwi's movement random streams.

## Licensing and correctness claims

This repository's [license](../../LICENSE) is MIT. ns-3 describes itself as GPLv2;
the inspected propagation headers are specifically `GPL-2.0-only`. Keep their
notices and assess obligations for distributed linked executables or copied code.
An optional build flag does not itself remove those obligations. Separate-process
deployment also should not be presented as an automatic legal exemption.
An independently written implementation of published mathematical equations is a
different approach from copying upstream code, but loses the claim of executing
the unchanged upstream implementation. This is an integration consideration, not
legal advice. [ns-3 licensing overview](https://www2.nsnam.org/about/what-is-ns-3/),
[propagation source license](https://raw.githubusercontent.com/nsnam/ns-3-dev-git/ns-3.44/src/propagation/model/propagation-loss-model.h)

Validation should compare the bridge against direct ns-3 MAC/PHY setups with the
same release, profile, geometry, payload, and random streams. Scenarios should
include isolated reception and airtime, equal-power simultaneous transmissions,
a strong interferer arriving during payload reception, and weak interference
that still permits decoding. Overlap alone must not be treated as certain loss.
Exercise `run_until` continuation, receive-triggered rebroadcasts, movement,
per-sender serialization, seed replay, and Schwi packet-processing delays. Run
the existing Schwi suite with the optional target absent. Hardware RSSI and
delivery measurements are still needed to validate real-world accuracy.

Validation in [esp_now_radio_tests.cpp](../tests/src/esp_now_radio_tests.cpp),
[esp_now_tests.cpp](../tests/src/esp_now_tests.cpp),
[ns3_radio_tests.cpp](../tests/src/ns3_radio_tests.cpp), and
[radio_backend_tests.cpp](../tests/src/radio_backend_tests.cpp) passed:

- Default build: 6/6 Schwi suites. The earlier downstream Disnet regression run
  passed 9/9 suites; its default radio path remains unchanged.
- ns-3-enabled build: 8/8 suites. Four MAC scenarios compare the adapter against
  ordinary upstream `Simulator::Run()`: visible/hidden senders with simultaneous
  and 100-microsecond-separated requests. Transmission times, sources, sequence
  numbers and action bodies match (opaque random bytes excluded); delivery
  counts, timestamps, sources and payloads also match. Five direct PHY-only
  comparisons remain, including a probabilistic interference boundary.
- On-air captures verify v1/v2 action headers, address flags, vendor fields,
  continuation elements, PHY rate, preamble, trailer size and restored payloads.
  Constraining the original MAC queue to one packet accounts for ten requests
  as one delivery and nine drops without duplicating drop notifications.
- AddressSanitizer and UndefinedBehaviorSanitizer: 8/8 suites. Schwi and its adapter
  were instrumented; the installed ns-3 libraries were not. LeakSanitizer cannot
  run in this terminal's tracing environment, so this run used
  `ASAN_OPTIONS=detect_leaks=0` and `UBSAN_OPTIONS=halt_on_error=1`.
- Independent core, PHY/MAC and framing reviews found no unresolved issues.

The example was checked against ns-3.44 commit
`43dce6710b8df69685e3479c1d33a571dda714ea`, built with assertions and logging.
With its fixed seed, the example delivered `2/2`
staggered frames, `2/2` frames from carrier-visible senders requesting 100 microseconds
apart, `1/2` frames from hidden senders requesting 100 microseconds apart, and
`0/2` forced simultaneous PHY-only frames. All four inspector exports parsed as
JSON and identified the selected backend. These scenarios do not establish
hardware accuracy.

Honest description: **Schwi's default behavior is preserved; the optional backend
uses actual ESP-NOW frame encoding and the original ns-3 Wi-Fi MAC/PHY engine,
with separately tested integration.** Do not describe this as Espressif's binary
driver, a board emulator, or a validated ESP32 hardware model.
