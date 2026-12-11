# Optional ESP-NOW radio model

Schwi can model shared-channel contention and reception through ns-3 instead of
the default FIFO medium. [`ns3_radio.hpp`](../include/bricks/schwi/ns3_radio.hpp)
and [`ns3_radio.cpp`](../src/ns3_radio.cpp) provide the optional backend;
[`esp_now.hpp`](../include/bricks/schwi/esp_now.hpp) supplies frame encoding.
Enable `SCHWI_WITH_NS3` and link `bricks::schwi_ns3`; CMake requires ns-3 3.44.
The default library remains header-only without it.

Default `EspNow` mode sends unencrypted broadcast action frames through ns-3's
Wi-Fi MAC queue, DCF and Yans PHY. The default profile is 2.4 GHz 802.11b at
1 Mbps with long preamble. ESP-NOW v2 allows 1470 application bytes; v1 allows
250. V2 splits vendor elements inside one frame. Broadcasts have no receiver
ACK or ACK-driven retries. Successful receptions then enter Schwi's device
processing queue. MAC queue loss is distinct from a transmitted signal's loss.
`PhyOnly` mode bypasses contention and uses each sender's FIFO plus synthetic
frame overhead for controlled comparisons.

Path loss is Friis free space unless `Ns3RadioConfig::path_loss_exponent` is set;
then it is log-distance with that exponent from the free-space loss at 1 m on the
configured channel. `fading_m` chains Nakagami fading with that m after it (1 is
Rayleigh), drawn per frame from ns-3's seeded streams, so a seeded run repeats.
Free space at the ESP32's 20 dBm decodes 150-byte frames far beyond 40 m, while in
practice boards reliably reach an estimated 5–15 m; that
fits exponent 4.7 and Rayleigh fading (97 % of frames at 10 m, 84 % at
15 m, 46 % at 20 m, none at 30 m; exponent 5.5 gives 84 % at 10 m and none at 20 m).
Those values are a fit to one observation, not a calibration; Friis stays the default so existing results hold.
Other ns-3 loss models are not exposed: models that need link identity or ns-3
time (Jakes, for example) need the richer interface [radio
research](radio-model-research.md) describes.

The two schedulers interleave without running past each other's pending work;
Schwi application events precede radio events at equal timestamps. ns-3's global
simulator permits only one live ns-3-backed Schwi simulation at a time.

Commit `b7e4930` added this backend. The [model notes](esp-now-wifi-model.md)
record integration details and fidelity limits; [radio research](radio-model-research.md)
records considered modeling approaches. Using upstream Wi-Fi machinery models
contention/interference without implementing a second MAC/PHY, while the optional
link keeps basic protocol tests small. Driver queues/settings remain assumptions:
this is not an Espressif firmware emulator or calibrated hardware range result.

The conditional Schwi tests cover frame encoding, ns-3 reception and backend
comparisons: `esp_now_tests.cpp`, `ns3_radio_tests.cpp` (including log-distance
loss and fading, `test_path_loss_and_fading`),
`esp_now_radio_tests.cpp`, `radio_backend_tests.cpp`, and
`radio_comparison_tests.cpp` in [`tests/src`](../tests/src). Test traffic and
seeds establish scenario results, not universal loss rates.
