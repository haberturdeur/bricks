#include <bricks/schwi.hpp>
#include <bricks/schwi/ns3_radio.hpp>

#include <cstddef>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <vector>

using namespace bricks::schwi;
using namespace std::chrono_literals;

namespace {

struct Transmit {
    std::byte marker{};
};
struct RadioState {
    std::size_t received = 0;
};

std::size_t run_scenario(Simulation::Duration request_offset, double sender_distance, std::size_t payload_size,
                         Ns3RadioMode mode, const char* output_path) {
    Simulation sim({.seed = 42, .radio_backend_factory = ns3_radio({.mode = mode})});
    const auto radios = sim.add_device_class(
        [] { return RadioState{}; }, on<Transmit>([payload_size](Context& context, RadioState&, const Transmit& event) {
            context.broadcast(std::vector<std::byte>(payload_size, event.marker));
        }),
        on<PacketReceived>([](Context&, RadioState& state, const PacketReceived&) { ++state.received; }));

    const auto first = sim.add_device(radios);
    const auto second = sim.add_device(radios);
    const auto receiver = sim.add_device(radios);
    sim.set_position(first, {-sender_distance, 0});
    sim.set_position(second, {sender_distance, 0});
    sim.set_position(receiver, {0, 0});
    sim.at(10ms, first, Transmit{std::byte{1}});
    sim.at(10ms + request_offset, second, Transmit{std::byte{2}});
    sim.run();

    std::ofstream output(output_path);
    output << visualization_json(sim);
    if (!output)
        throw std::runtime_error("could not write radio visualization");
    return sim.state(receiver).received;
}

} // namespace

int main() {
    // ns-3 owns a process-global simulator. Destroy each scenario before the next.
    const auto staggered = run_scenario(20ms, 10, 200, Ns3RadioMode::EspNow, "schwi_ns3_staggered.json");
    const auto visible = run_scenario(100us, 10, 200, Ns3RadioMode::EspNow, "schwi_ns3_visible.json");
    // Both senders reach the central receiver, but cannot detect each other's
    // preambles. Longer v2 frames make overlapping hidden transmissions likely.
    const auto hidden = run_scenario(100us, 800, 1470, Ns3RadioMode::EspNow, "schwi_ns3_hidden.json");
    const auto forced = run_scenario(0ms, 10, 200, Ns3RadioMode::PhyOnly, "schwi_ns3_phy_only.json");
    std::cout << "staggered: " << staggered << "/2 packets received\n"
              << "overlapping requests with carrier sensing: " << visible << "/2 packets received\n"
              << "overlapping requests at hidden terminals: " << hidden << "/2 packets received\n"
              << "forced PHY-only overlap: " << forced << "/2 packets received\n"
              << "Load the four schwi_ns3_*.json files in examples/inspector.html.\n";
}
