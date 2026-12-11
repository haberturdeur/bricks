#include <bricks/schwi.hpp>
#include <cassert>
#include <limits>

using namespace bricks::schwi;
using namespace std::chrono_literals;

ObjectiveMovement route() {
    return {.objectives = {
                {{0, 0}, {1, 1}, {{1, 1}, {2, 0}}},
                {{10, 0}, {0, 0}, {}},
                {{0, 10}, {0, 0}, {}}},
            .speed = {2, 2}, .update_interval = 100ms};
}

void travel_and_stop() {
    Simulation sim;
    auto cls = sim.add_device_class([] { return std::vector<std::size_t>{}; },
        on<ObjectiveReached>([](Context&, auto& state, const ObjectiveReached& e) { state.push_back(e.objective); }));
    auto player = sim.add_device(cls);
    start_objective_movement(sim, player, route(), 10s);
    sim.run_until(Simulation::TimePoint{1s});
    assert(sim.position(player).x == 0);
    sim.run_until(Simulation::TimePoint{3s});
    assert(std::abs(sim.position(player).x - 4) < 1e-9);
    sim.run();
    assert(sim.position(player).x == 10);
    assert((sim.state(player) == std::vector<std::size_t>{0, 1}));
    assert(sim.now() <= Simulation::TimePoint{10s});

    auto handle = start_objective_movement(sim, player, route(), 10s);
    handle.stop();
    sim.run();
    assert(sim.position(player).x == 0);
}

std::vector<double> trajectory(std::uint64_t seed, bool chunked = false, bool extra_player = false, bool strategy = false) {
    Simulation sim({.seed = seed});
    auto cls = sim.add_device_class([] { return 0; });
    auto player = sim.add_device(cls);
    auto model = route();
    model.speed = {1, 4};
    model.objectives[0].transitions = {{1, 1}, {2, 3}};
    model.objectives[1].transitions = {{0, 1}};
    model.objectives[2].transitions = {{0, 1}};
    if (strategy)
        model.strategy = [](const Simulation&, DeviceHandle, std::size_t,
                            std::span<const ObjectiveTransition> defaults) {
            return std::vector<ObjectiveTransition>{defaults.begin(), defaults.end()};
        };
    start_objective_movement(sim, player, model, 30s);
    if (extra_player)
        start_objective_movement(sim, sim.add_device(cls), model, 30s);
    if (chunked)
        sim.run_until(Simulation::TimePoint{1250ms});
    sim.run();
    assert(sim.now() == Simulation::TimePoint{30s});
    std::vector<double> result;
    for (const auto& entry : sim.log())
        if (entry.kind == LogEntry::Kind::DeviceMoved && entry.source == player.raw) {
            result.push_back(entry.position->x);
            result.push_back(entry.position->y);
        }
    return result;
}

void validation() {
    Simulation sim;
    auto player = sim.add_device(sim.add_device_class([] { return 0; }));
    auto rejects = [&](ObjectiveMovement model) {
        const auto count = sim.log().size();
        bool threw = false;
        try { start_objective_movement(sim, player, std::move(model), 1s); }
        catch (const std::invalid_argument&) { threw = true; }
        assert(threw && sim.trace().empty() && sim.log().size() == count);
    };
    auto model = route(); model.speed.min = 0; rejects(model);
    model = route(); model.objectives[0].transitions[0].weight = -1; rejects(model);
    model = route(); model.objectives[0].transitions[0].target = 42; rejects(model);
    model = route(); model.update_interval = 0s; rejects(model);
    model = route(); model.objectives[0].position.x = std::numeric_limits<double>::quiet_NaN(); rejects(model);
    model = route(); model.objectives.clear(); rejects(model);
}

void bounded_cycles_and_partial_step() {
    Simulation sim;
    auto player = sim.add_device(sim.add_device_class([] { return 0; }));
    auto model = route();
    model.objectives[0].dwell_seconds = {0, 0};
    start_objective_movement(sim, player, model, 1250ms);
    sim.run();
    assert(std::abs(sim.position(player).x - 2.5) < 1e-9);
    model.objectives[0].transitions = {{0, 1}};
    start_objective_movement(sim, player, model, 1s);
    sim.run();
    assert(sim.now() == Simulation::TimePoint{2250ms});
}

void radio_during_travel() {
    Simulation sim({.radio = {
        .rssi_from_distance = [](double distance) { return -distance; },
        .reachability_threshold = -3.0,
    }});
    auto cls = sim.add_device_class([] { return 0; },
        on<int>([](Context& ctx, int&, const int&) { ctx.broadcast({}); }),
        on<PacketReceived>([](Context&, int& received, const PacketReceived&) { ++received; }));
    auto player = sim.add_device(cls);
    auto station = sim.add_device(cls);
    sim.set_position(station, {0, 0});
    start_objective_movement(sim, player, route(), 10s);
    sim.at(500ms, player, 0);
    sim.at(4s, player, 0);
    sim.run();
    assert(sim.state(station) == 1);
    bool dropped = false;
    for (const auto& entry : sim.log())
        dropped |= entry.kind == LogEntry::Kind::PacketDropped;
    assert(dropped);
}

void state_dependent_strategy() {
    struct Player { bool ready = false; std::vector<std::size_t> visits; };
    struct Game { std::size_t target = 1; };
    Simulation sim({.seed = 17});
    auto game = sim.add_device(sim.add_device_class([] { return Game{}; }));
    auto player = sim.add_device(sim.add_device_class([] { return Player{}; },
        on<ObjectiveReached>([](Context&, Player& state, const ObjectiveReached& event) {
            state.visits.push_back(event.objective);
        })));
    auto model = route();
    model.objectives[0].dwell_seconds = {0, 0};
    model.speed = {10, 10};
    // No graph edges required: the strategy can generate destinations itself.
    model.objectives[0].transitions.clear();
    model.strategy = [game](const Simulation& current, DeviceHandle self, std::size_t from,
                            std::span<const ObjectiveTransition>) {
        if (!current.state<Player>(self).ready || from != 0)
            return std::vector<ObjectiveTransition>{};
        return std::vector<ObjectiveTransition>{{current.state(game).target, 1}};
    };
    start_objective_movement(sim, player, model, 3s);
    sim.at(500ms, [=](Simulation& current) {
        current.state(player).ready = true;
        current.state(game).target = 2;
    });
    // Changing the game in transit must not redirect the committed journey.
    sim.at(800ms, [=](Simulation& current) { current.state(game).target = 1; });
    sim.run_until(Simulation::TimePoint{400ms});
    assert(sim.position(player).x == 0 && sim.position(player).y == 0);
    sim.run();
    assert((sim.state(player).visits == std::vector<std::size_t>{0, 2}));
    assert(sim.position(player).x == 0 && sim.position(player).y == 10);
    assert(sim.now() == Simulation::TimePoint{3s});
}

void invalid_strategy_output() {
    for (auto bad : std::vector<ObjectiveTransition>{{99, 1}, {1, -1},
             {1, std::numeric_limits<double>::quiet_NaN()}, {1, std::numeric_limits<double>::infinity()}}) {
        Simulation sim;
        auto player = sim.add_device(sim.add_device_class([] { return 0; }));
        auto model = route();
        model.strategy = [bad](const Simulation&, DeviceHandle, std::size_t,
                               std::span<const ObjectiveTransition>) {
            return std::vector<ObjectiveTransition>{bad};
        };
        start_objective_movement(sim, player, model, 3s);
        bool threw = false;
        try { sim.run(); } catch (const std::invalid_argument&) { threw = true; }
        assert(threw);
        assert(sim.position(player).x == 0 && sim.position(player).y == 0);
    }
}

void pause_and_resume() {
    Simulation sim;
    auto player = sim.add_device(sim.add_device_class([] { return 0; }));
    const auto movement = start_objective_movement(sim, player, route(), 30s);
    assert(movement.status().objective == 0 && !movement.status().travelling);
    sim.run_until(Simulation::TimePoint{3s});
    assert(movement.status().objective == 1 && movement.status().travelling);
    movement.pause();
    sim.run_until(Simulation::TimePoint{5s});
    assert(std::abs(sim.position(player).x - 4) < 1e-9);
    sim.set_position(player, {10, 6});
    movement.resume();
    sim.run_until(Simulation::TimePoint{6s});
    assert(std::abs(sim.position(player).y - 4) < 1e-9);
    sim.run();
    assert(sim.position(player).y == 0 && !movement.status().travelling);
}

int main() {
    pause_and_resume();
    state_dependent_strategy();
    invalid_strategy_output();
    radio_during_travel();
    travel_and_stop();
    assert(trajectory(42) == trajectory(42));
    assert(trajectory(42) == trajectory(42, true));
    assert(trajectory(42) == trajectory(42, false, true));
    assert(trajectory(42) != trajectory(43));
    assert(trajectory(42) == trajectory(42, false, false, true));
    validation();
    bounded_cycles_and_partial_step();
}
