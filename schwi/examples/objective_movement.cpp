#include <bricks/schwi.hpp>
#include <fstream>
#include <iostream>

using namespace bricks::schwi;
using namespace std::chrono_literals;

struct PlayerState {
    bool courier = false;
    bool carrying_supplies = false;
    std::size_t visits = 0;
};

struct GameState {
    std::size_t priority_enclave = 1;
};

int main(int argc, char** argv) {
    std::uint64_t seed = 42;
    if (argc > 2) {
        std::cerr << "Usage: schwi_objective_movement [seed]\n";
        return 1;
    }
    if (argc == 2) {
        const std::string_view input{argv[1]};
        const auto [end, error] = std::from_chars(input.data(), input.data() + input.size(), seed);
        if (error != std::errc{} || end != input.data() + input.size()) {
            std::cerr << "Seed must be an unsigned 64-bit integer\n";
            return 1;
        }
    }
    Simulation sim({.seed = seed});
    // Base, two enclaves, and a meeting point. Weights need not sum to one.
    ObjectiveMovement movement{
        .objectives = {
            {{0, 0}, {5, 15}, {{1, 3}, {2, 1}}},
            {{100, 0}, {10, 30}, {{0, 1}, {2, 2}, {3, 4}}},
            {{0, 100}, {10, 30}, {{0, 1}, {1, 2}, {3, 4}}},
            {{75, 75}, {20, 60}, {{0, 2}, {1, 1}, {2, 1}}},
        },
        .speed = {1.0, 2.5},
        .update_interval = 500ms,
    };
    const auto game = sim.add_device(sim.add_device_class([] { return GameState{}; }));
    const auto player = sim.add_device_class([] { return PlayerState{}; },
        on<ObjectiveReached>([](Context& ctx, PlayerState& state, const ObjectiveReached& event) {
            ++state.visits;
            state.carrying_supplies = event.objective == 0;
            ctx.broadcast({std::byte{1}});
        }));
    movement.strategy = [game](const Simulation& current, DeviceHandle self, std::size_t,
                               std::span<const ObjectiveTransition> defaults) {
        const auto& state = current.state<PlayerState>(self);
        if (state.courier) {
            const auto destination = state.carrying_supplies ? current.state(game).priority_enclave : 0;
            return std::vector<ObjectiveTransition>{{destination, 1}};
        }
        // Explorers retain probabilistic routes, favoring the current priority enclave.
        std::vector<ObjectiveTransition> choices(defaults.begin(), defaults.end());
        for (auto& choice : choices)
            if (choice.target == current.state(game).priority_enclave)
                choice.weight *= 3;
        return choices;
    };
    for (int i = 0; i < 8; ++i) {
        auto device = sim.add_device(player);
        sim.state(device).courier = i < 3;
        start_objective_movement(sim, device, movement, 10min);
    }
    sim.at(5min, [game](Simulation& current) { current.state(game).priority_enclave = 2; });
    sim.run();
    std::ofstream output("schwi_movement.json");
    output << visualization_json(sim);
    if (!output) {
        std::cerr << "Could not write schwi_movement.json\n";
        return 1;
    }
    std::cout << "Wrote schwi_movement.json (seed " << seed << ")\n";
}
