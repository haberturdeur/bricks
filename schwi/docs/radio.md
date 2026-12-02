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
comparisons: `esp_now_tests.cpp`, `ns3_radio_tests.cpp`,
`esp_now_radio_tests.cpp`, `radio_backend_tests.cpp`, and
`radio_comparison_tests.cpp` in [`tests/src`](../tests/src). Test traffic and
seeds establish scenario results, not universal loss rates.
