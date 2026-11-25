#include <bricks/schwi.hpp>
#include <cassert>
#include <limits>
#include <string>

using namespace bricks::schwi;
using namespace std::chrono_literals;
struct Input { std::string value; };
struct Path { Position target; int calls = 0; };
static int make_zero() { return 0; }
static DeviceHandle other{};
static bool saw_start_position = true;

static Position callback(Simulation& sim, DeviceHandle device, Simulation::Duration dt, std::any& data) {
    auto& path = std::any_cast<Path&>(data);
    ++path.calls;
    const auto p = sim.position(device);
    if (device.value == 0 && path.calls == 1 && other.value != 0)
        saw_start_position = sim.position(other).x == 0.0;
    const double seconds = std::chrono::duration<double>(dt).count();
    const double remaining = path.target.x - p.x;
    if (remaining <= 0) return {};
    return {std::min(1.0, remaining / seconds), 0};
}

static Position moving_right(Simulation&, DeviceHandle, Simulation::Duration, std::any&) { return {1, 0}; }
static Position moving_up(Simulation&, DeviceHandle, Simulation::Duration, std::any&) { return {0, 2}; }
static Position nonfinite(Simulation&, DeviceHandle, Simulation::Duration, std::any&) {
    return {std::numeric_limits<double>::infinity(), 0};
}
static Position add_device_once(Simulation& sim, DeviceHandle, Simulation::Duration, std::any& data) {
    if (!data.has_value()) return {};
    bool& added = std::any_cast<bool&>(data);
    if (!added) {
        added = true;
        sim.add_device(sim.add_device_class([] { return 0; }));
    }
    return {};
}
static Position nested_advance(Simulation& sim, DeviceHandle, Simulation::Duration, std::any&) {
    const auto before = sim.now();
    int rejected = 0;
    try { sim.run(); } catch (const std::logic_error&) { ++rejected; }
    try { sim.run_until(before + 1s); } catch (const std::logic_error&) { ++rejected; }
    try { sim.run_for(1s, 1ms); } catch (const std::logic_error&) { ++rejected; }
    assert(rejected == 3 && sim.now() == before);
    return {};
}
static Position throwing_callback(Simulation&, DeviceHandle, Simulation::Duration, std::any&) {
    throw std::runtime_error("callback failure");
}

int main() {
    Simulation sim;
    std::string received;
    double input_position = -1;
    auto device_class = sim.add_device_class([] { return 0; },
        on<Input>([&](Context& ctx, int&, const Input& input) {
            received = input.value;
            input_position = ctx.position(ctx.self()).x;
        }));
    auto device = sim.add_device(device_class);
    auto device2 = sim.add_device(device_class);
    other = device2;
    sim.set_device_data(device, Path{{2, 0}});
    sim.set_device_data(device2, Path{{2, 0}});
    sim.register_movement_callback(device_class, callback);
    sim.at(500ms, device, Input{"mid-step"});
    sim.run_for(1500ms, 1s);
    assert(std::any_cast<Path&>(sim.device_data(device)).calls == 2);
    assert(std::any_cast<Path&>(sim.device_data(device2)).calls == 2);
    assert(sim.position(device).x == 1.5 && sim.position(device2).x == 1.5);
    assert(saw_start_position && received == "mid-step" && input_position == 0.5);

    // Runtime registration from a queued event becomes active at the next tick.
    Simulation registered;
    auto stationary_class = registered.add_device_class([] { return 0; });
    auto stationary = registered.add_device(stationary_class);
    registered.set_position(stationary, {});
    registered.at(500ms, [&](Simulation& current) { current.register_movement_callback(stationary_class.handle, moving_right); });
    registered.run_for(2s, 1s);
    assert(registered.position(stationary).x == 1.0);

    // Replacing the callback during a step applies only on the following step.
    Simulation replaced;
    auto moving_class = replaced.add_device_class([] { return 0; });
    auto moving = replaced.add_device(moving_class);
    replaced.set_position(moving, {});
    replaced.register_movement_callback(moving_class, moving_right);
    replaced.at(500ms, [&](Simulation& current) { current.register_movement_callback(moving_class.handle, moving_up); });
    replaced.run_for(2s, 1s);
    assert(replaced.position(moving).x == 1.0 && replaced.position(moving).y == 2.0);

    bool rejected = false;
    try { replaced.run_for(1s, 0ns); } catch (const std::invalid_argument&) { rejected = true; }
    assert(rejected);
    Simulation invalid_velocity;
    auto invalid_class = invalid_velocity.add_device_class([] { return 0; });
    auto invalid_device = invalid_velocity.add_device(invalid_class);
    invalid_velocity.set_position(invalid_device, {});
    invalid_velocity.register_movement_callback(invalid_class, nonfinite);
    rejected = false;
    try { invalid_velocity.run_for(1s, 1s); } catch (const std::invalid_argument&) { rejected = true; }
    assert(rejected);

    // Empty any is passed directly; mutations persist and device addition is safe.
    Simulation owned_data;
    auto owned_class = owned_data.add_device_class([] { return 0; });
    auto owned_device = owned_data.add_device(owned_class);
    owned_data.set_position(owned_device, {});
    assert(!owned_data.device_data(owned_device).has_value());
    bool bad_cast = false;
    try { (void)std::any_cast<Path&>(owned_data.device_data(owned_device)); }
    catch (const std::bad_any_cast&) { bad_cast = true; }
    assert(bad_cast);
    owned_data.set_device_data(owned_device, false);
    owned_data.register_movement_callback(owned_class, add_device_once);
    owned_data.run_for(2s, 1s);
    assert(std::any_cast<bool>(owned_data.device_data(owned_device)));
    assert(owned_data.state<int>(DeviceHandle{1}) == 0);

    // Class identity distinguishes independent definitions even when their State type is identical.
    Simulation classes;
    auto class_a = classes.add_device_class(make_zero);
    auto class_b = classes.add_device_class(make_zero);
    auto class_c = classes.add_device_class(make_zero);
    auto class_a_copy = class_a;
    assert(class_a.handle != class_b.handle);
    assert(class_a_copy.handle == class_a.handle);
    auto a1 = classes.add_device(class_a);
    auto a2 = classes.add_device(class_a);
    auto b1 = classes.add_device(class_b);
    auto c1 = classes.add_device(class_c);
    for (auto handle : {a1.raw, a2.raw, b1.raw, c1.raw}) classes.set_position(handle, {});
    classes.register_movement_callback(class_a, [](Simulation&, DeviceHandle, Simulation::Duration, std::any&) {
        return Position{1, 0};
    });
    classes.register_movement_callback(class_b.handle, [](Simulation&, DeviceHandle, Simulation::Duration, std::any&) {
        return Position{2, 0};
    });
    classes.at(500ms, [handle = c1.raw](Simulation& current) { current.set_position(handle, {7, 0}); });
    classes.run_for(1s, 1s);
    assert(classes.position(a1).x == 1 && classes.position(a2).x == 1 && classes.position(b1).x == 2);
    assert(classes.position(c1).x == 7); // No callback means run_for never rewrites the class's position.
    Simulation second_sim;
    auto reused_a = second_sim.add_device(class_a_copy);
    assert(class_a.handle == class_a_copy.handle);
    assert(second_sim.state<int>(reused_a) == 0);

    // Captured mutable callback state is retained across ticks.
    Simulation mutable_callback;
    auto mutable_class = mutable_callback.add_device_class([] { return 0; });
    auto mutable_device = mutable_callback.add_device(mutable_class);
    mutable_callback.set_position(mutable_device, {});
    mutable_callback.register_movement_callback(mutable_class, [calls = 0](Simulation&, DeviceHandle,
                                                                           Simulation::Duration, std::any&) mutable {
        return Position{static_cast<double>(++calls), 0};
    });
    mutable_callback.run_for(2s, 1s);
    assert(mutable_callback.position(mutable_device).x == 3);

    Simulation nested;
    auto nested_class = nested.add_device_class([] { return 0; });
    auto nested_device = nested.add_device(nested_class);
    nested.set_position(nested_device, {});
    nested.register_movement_callback(nested_class, nested_advance);
    nested.run_for(1s, 1s);
    assert(nested.now() == Simulation::TimePoint{} + 1s);

    Simulation throwing;
    auto throwing_class = throwing.add_device_class([] { return 0; });
    auto throwing_device = throwing.add_device(throwing_class);
    throwing.set_position(throwing_device, {});
    throwing.register_movement_callback(throwing_class, throwing_callback);
    bool threw = false;
    try { throwing.run_for(1s, 1s); } catch (const std::runtime_error&) { threw = true; }
    assert(threw);
    throwing.run_until(Simulation::TimePoint{} + 1s);
    assert(throwing.now() == Simulation::TimePoint{} + 1s);

    // Earlier callbacks can mutate a later device's position before its callback runs.
    Simulation live;
    auto live_a_class = live.add_device_class([] { return 0; });
    auto live_b_class = live.add_device_class([] { return 0; });
    auto a = live.add_device(live_a_class);
    auto b = live.add_device(live_b_class);
    live.set_position(a, {});
    live.set_position(b, {});
    live.register_movement_callback(live_a_class, [target = b.raw](Simulation& current, DeviceHandle,
        Simulation::Duration, std::any&) { current.set_position(target, {100, 0}); return Position{}; });
    live.register_movement_callback(live_b_class, [](Simulation& current, DeviceHandle device,
        Simulation::Duration, std::any&) { assert(current.position(device).x == 100); return Position{1, 0}; });
    live.run_for(1s, 1s);
    assert(live.position(b).x == 101);

    Simulation teleport;
    auto teleport_class = teleport.add_device_class([] { return 0; });
    auto teleported = teleport.add_device(teleport_class);
    teleport.set_position(teleported, {});
    teleport.register_movement_callback(teleport_class, moving_right);
    teleport.at(500ms, [handle = teleported.raw](Simulation& current) { current.set_position(handle, {100, 0}); });
    teleport.run_for(1s, 1s);
    assert(teleport.position(teleported).x == 100.5);

    Simulation threshold({.minimum_movement_update = 5ns});
    auto threshold_class = threshold.add_device_class([] { return 0; });
    auto threshold_device = threshold.add_device(threshold_class);
    threshold.set_position(threshold_device, {});
    threshold.register_movement_callback(threshold_class, moving_right);
    double position_at_fifth_ns = -1;
    std::vector<double> threshold_observations;
    for (int i = 1; i <= 5; ++i)
        threshold.at(std::chrono::nanoseconds{i}, [&, i, handle = threshold_device.raw](Simulation& current) {
            threshold_observations.push_back(current.position(handle).x);
            if (i == 5) position_at_fifth_ns = current.position(handle).x;
        });
    threshold.at(5ns, [&, handle = threshold_device.raw](Simulation& current) {
        threshold_observations.push_back(current.position(handle).x);
    });
    threshold.run_for(7ns, 7ns);
    assert(position_at_fifth_ns == 5e-9);
    assert(threshold_observations[0] == 0 && threshold_observations[1] == 0 &&
           threshold_observations[2] == 0 && threshold_observations[3] == 0);
    assert(threshold_observations[4] == 5e-9 && threshold_observations[5] == 5e-9);
    assert(threshold.position(threshold_device).x == 7e-9);

    Simulation threshold_teleport({.minimum_movement_update = 1s});
    auto threshold_teleport_class = threshold_teleport.add_device_class([] { return 0; });
    auto threshold_teleport_device = threshold_teleport.add_device(threshold_teleport_class);
    threshold_teleport.set_position(threshold_teleport_device, {});
    threshold_teleport.register_movement_callback(threshold_teleport_class, moving_right);
    threshold_teleport.at(500ms, [handle = threshold_teleport_device.raw](Simulation& current) {
        current.set_position(handle, {100, 0});
    });
    threshold_teleport.run_for(1s, 1s);
    assert(threshold_teleport.position(threshold_teleport_device).x == 100.5);

    Simulation threshold_boundary({.minimum_movement_update = 1s});
    auto boundary_class = threshold_boundary.add_device_class([] { return 0; });
    auto boundary_device = threshold_boundary.add_device(boundary_class);
    threshold_boundary.set_position(boundary_device, {});
    threshold_boundary.register_movement_callback(boundary_class, moving_right);
    double boundary_observation = -1;
    threshold_boundary.at(1s, [&, handle = boundary_device.raw](Simulation& current) {
        boundary_observation = current.position(handle).x;
    });
    threshold_boundary.run_for(1s, 1s);
    assert(boundary_observation == 1.0);

    // A radio broadcast at an interval boundary uses the integrated boundary position.
    struct SendNow {};
    Simulation radio({.radio = {.rssi_from_distance = [](double distance) { return -distance; },
                                .reachability_threshold = -5.0}, .seed = 0});
    auto sender_class = radio.add_device_class([] { return 0; },
        on<SendNow>([](Context& ctx, int&, const SendNow&) { ctx.broadcast({std::byte{1}}); }));
    auto receiver_class = radio.add_device_class([] { return 0; },
        on<PacketReceived>([](Context&, int& count, const PacketReceived&) { ++count; }));
    auto sender = radio.add_device(sender_class);
    auto receiver = radio.add_device(receiver_class);
    radio.set_position(sender, {0, 0});
    radio.set_position(receiver, {10, 0});
    radio.register_movement_callback(sender_class, [](Simulation&, DeviceHandle, Simulation::Duration,
                                                       std::any&) { return Position{6, 0}; });
    radio.at(1s, sender, SendNow{});
    radio.run_for(1s, 1s);
    radio.run();
    assert(radio.state<int>(receiver) == 1);

    // An event exception stops run_for, and its movement velocity is not retained by later runs.
    Simulation stopped;
    auto stopped_class = stopped.add_device_class([] { return 0; });
    auto stopped_device = stopped.add_device(stopped_class);
    stopped.set_position(stopped_device, {});
    stopped.register_movement_callback(stopped_class, moving_right);
    stopped.at(500ms, [](Simulation&) { throw std::runtime_error("event failure"); });
    threw = false;
    try { stopped.run_for(1s, 1s); } catch (const std::runtime_error&) { threw = true; }
    assert(threw && stopped.position(stopped_device).x == 0.5);
    stopped.run_until(Simulation::TimePoint{} + 1s);
    assert(stopped.position(stopped_device).x == 0.5);
}
