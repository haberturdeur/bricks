#include <bricks/schwi.hpp>
#include <fstream>
#include <iostream>

using namespace bricks::schwi;
using namespace std::chrono_literals;

struct Walker { Position target; };
struct Input { DeviceHandle source; std::string value; };

static Position move_toward(Simulation& sim, DeviceHandle device, Simulation::Duration dt,
                            std::any& data, double speed_limit) {
    if (!data.has_value()) return {};
    auto& walker = std::any_cast<Walker&>(data);
    const Position here = sim.position(device);
    auto& last_input = sim.state<std::string>(device);
    if (!last_input.empty()) {
        walker.target = {here.x + 10.0, here.y};
        last_input.clear();
    }
    const double dx = walker.target.x - here.x, dy = walker.target.y - here.y;
    const double distance = std::hypot(dx, dy);
    const double seconds = std::chrono::duration<double>(dt).count();
    if (distance == 0.0) return {0, 0};
    const double speed = std::min(speed_limit, distance / seconds);
    return {speed * dx / distance, speed * dy / distance};
}

int main(int argc, char** argv) {
    const auto seed = argc > 1 ? std::stoull(argv[1]) : 42;
    Simulation sim({.seed = seed});
    auto walkers = sim.add_device_class([] { return std::string{}; },
        on<Input>([](Context&, std::string& last_input, const Input& input) {
            last_input = input.value;
        }));
    auto vehicles = sim.add_device_class([] { return std::string{}; },
        on<Input>([](Context&, std::string& last_input, const Input& input) {
            last_input = input.value;
        }));
    sim.register_movement_callback(walkers, [](Simulation& current, DeviceHandle device,
                                               Simulation::Duration dt, std::any& data) {
        return move_toward(current, device, dt, data, 2.0);
    });
    sim.register_movement_callback(vehicles, [](Simulation& current, DeviceHandle device,
                                                Simulation::Duration dt, std::any& data) {
        return move_toward(current, device, dt, data, 5.0);
    });
    for (int i = 0; i < 4; ++i) {
        auto device = sim.add_device(walkers);
        const Position start{static_cast<double>(i * 5), 0};
        sim.set_position(device, start);
        sim.set_device_data(device, Walker{{start.x, 20.0}});
        sim.at(5s, device, Input{device, "change-target"});
    }
    for (int i = 0; i < 2; ++i) {
        auto device = sim.add_device(vehicles);
        const Position start{static_cast<double>(i * 5), -10};
        sim.set_position(device, start);
        sim.set_device_data(device, Walker{{start.x, 20.0}});
    }
    sim.run_for(10s, 250ms);
    std::ofstream out("schwi_cpp_game.json");
    out << visualization_json(sim);
    std::cout << "Completed 10 seconds of movement; wrote schwi_cpp_game.json\n";
}
