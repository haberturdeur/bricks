#pragma once

#include "core.hpp"
#include "esp_now.hpp"

#include <optional>

namespace bricks::schwi {

enum class Ns3RadioMode { EspNow, PhyOnly };

/** Configuration for the optional, single-channel ns-3 3.44 Wi-Fi backend.
 * Positions are metres. Frames use 802.11b, 1 Mbps, and a long preamble.
 * EspNow uses upstream DCF channel access and unencrypted broadcast ESP-NOW
 * action frames. PhyOnly bypasses the MAC for reference experiments.
 * Only one backend may be alive per process.
 */
struct Ns3RadioConfig {
    Ns3RadioMode mode = Ns3RadioMode::EspNow;
    EspNowVersion esp_now_version = EspNowVersion::V2;
    std::uint8_t channel = 1;
    double tx_power_dbm = 20.0;
    double rx_noise_figure_db = 7.0;
    double rx_sensitivity_dbm = -101.0;
    // PhyOnly only: synthetic action body overhead beyond MAC header/FCS.
    std::uint32_t frame_overhead_bytes = 15;
    std::uint64_t rng_run = 1;
    // Path loss: empty is Friis free space. Otherwise log-distance with this exponent,
    // from the free-space loss at 1 m on the channel; 2 is free space, larger values
    // stand for walls, bodies and small antennas.
    std::optional<double> path_loss_exponent{};
    // Nakagami fading after the path loss, with this m (1 is Rayleigh); empty is none.
    // Fading turns a sharp reach into a margin where frames arrive only sometimes.
    std::optional<double> fading_m{};
};

/** Link bricks::schwi_ns3 and assign this factory to Config::radio_backend_factory.
 * The ordinary bricks::schwi target never includes or links ns-3.
 */
[[nodiscard]] std::function<std::unique_ptr<RadioBackend>()> ns3_radio(Ns3RadioConfig config = {});

} // namespace bricks::schwi
