#include "bricks/schwi.hpp"
#include "bricks/schwi/ns3_radio.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <iostream>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace {
using namespace bricks::schwi;
using namespace std::chrono_literals;

struct Scenario {
    std::string_view name;
    Simulation::Duration offset;
    std::size_t packets_per_sender;
    Simulation::Duration deadline;
};

// Every scenario uses the same seed, two senders 20 m apart, a receiver
// between them, and 1470-byte application payloads. Only the backend varies.
constexpr std::array scenarios{
    Scenario{"isolated control", 30ms, 1, 100ms},
    Scenario{"both delivered within 1 ms", 100us, 1, 1ms},
    Scenario{"simultaneous sends both delivered", 0ms, 1, 100ms},
    Scenario{"40-packet burst delivered within 100 ms", 0ms, 20, 100ms},
};

struct Send {};
struct State {
    std::size_t received = 0;
};

std::size_t run(const Scenario& scenario, bool esp_now) {
    Config config{.seed = 42};
    if (esp_now)
        config.radio_backend_factory = ns3_radio();
    Simulation sim(config);
    const auto nodes = sim.add_device_class(
        [] { return State{}; },
        on<Send>([](Context& ctx, State&, const Send&) { ctx.broadcast(std::vector<std::byte>(1470, std::byte{42})); }),
        on<PacketReceived>([](Context&, State& state, const PacketReceived& packet) {
            if (packet.payload != std::vector<std::byte>(1470, std::byte{42}))
                throw std::runtime_error("comparison received a corrupt payload");
            ++state.received;
        }));
    const auto first = sim.add_device(nodes);
    const auto second = sim.add_device(nodes);
    const auto receiver = sim.add_device(nodes);
    sim.set_position(first, {-10, 0});
    sim.set_position(second, {10, 0});
    sim.set_position(receiver, {0, 0});
    for (std::size_t i = 0; i < scenario.packets_per_sender; ++i) {
        sim.at(10ms, first, Send{});
        sim.at(10ms + scenario.offset, second, Send{});
    }
    sim.run_until(Simulation::TimePoint{10ms + scenario.deadline});
    return sim.state<State>(receiver).received;
}

void compare() {
    std::cout << "Scenario | Original radio | ESP-NOW MAC/PHY | Old all-delivered assertion\n";
    for (std::size_t i = 0; i < scenarios.size(); ++i) {
        const auto& scenario = scenarios[i];
        const auto expected = 2 * scenario.packets_per_sender;
        const auto old_count = run(scenario, false);
        const auto new_count = run(scenario, true);
        std::cout << scenario.name << " | " << old_count << '/' << expected << " | " << new_count << '/' << expected
                  << " | old=" << (old_count == expected ? "PASS" : "FAIL")
                  << ", new=" << (new_count == expected ? "PASS" : "FAIL") << '\n';
        if (old_count != expected)
            throw std::runtime_error("original radio no longer satisfies its all-delivered expectation");
        if (i == 0 ? new_count != expected : new_count >= expected)
            throw std::runtime_error("radio comparison did not show the expected control/difference");
        if (i == 1 && new_count != 0)
            throw std::runtime_error("ESP-NOW frame arrived before its airtime elapsed");
    }
}

// An opt-in executable demonstration of the SAME assertions against either
// backend. It intentionally returns failure for ESP-NOW. The ordinary CTest
// comparison verifies both behaviors instead of putting known failures in CI.
int legacy_contract(bool esp_now) {
    bool passed = true;
    for (const auto& scenario : scenarios) {
        const auto expected = 2 * scenario.packets_per_sender;
        const auto count = run(scenario, esp_now);
        const bool ok = count == expected;
        std::cout << (ok ? "PASS: " : "FAIL: ") << scenario.name << ": received " << count << ", expected " << expected
                  << '\n';
        passed &= ok;
    }
    return passed ? 0 : 1;
}
} // namespace

int main(int argc, char** argv) {
    try {
        if (argc == 1) {
            compare();
            return 0;
        }
        if (argc == 3 && std::string_view(argv[1]) == "--legacy-contract") {
            if (std::string_view(argv[2]) == "original")
                return legacy_contract(false);
            if (std::string_view(argv[2]) == "esp-now")
                return legacy_contract(true);
        }
        std::cerr << "Usage: schwi_radio_comparison_tests [--legacy-contract original|esp-now]\n";
        return 2;
    } catch (const std::exception& error) {
        std::cerr << "Radio comparison failed: " << error.what() << '\n';
        return 2;
    }
}
