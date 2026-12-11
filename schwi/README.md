# Schwi

[Feature behaviour and design rationale](docs/README.md).

Host-side discrete-event simulation for small networks of stateful devices.

`schwi` is a header-only C++20 library. Devices hold arbitrary state, react to
typed events, can move in 2D space, and can exchange broadcast packets when the
configured RSSI model says they are reachable. Reusable device definitions can
be declared once with `add_device_class(...)` and instantiated multiple times
with `add_device(...)`.
Broadcast delivery uses a tiny nonzero propagation delay by default so send and
receive events remain distinct in the timeline.

## Build

```cmake
add_subdirectory(path/to/schwi)
target_link_libraries(your_target PRIVATE bricks::schwi)
```

To build the export example as part of the standalone `schwi` project:

```sh
cmake -S path/to/schwi -B path/to/schwi/build
cmake --build path/to/schwi/build --target schwi_visualization_export
```

## Minimal Example

```cpp
#include <bricks/schwi.hpp>

#include <chrono>
#include <cstddef>
#include <vector>

using namespace std::chrono_literals;

struct ButtonPress {
    int value = 0;
};

struct NodeState {
    int presses = 0;
    std::vector<int> received;
};

int main() {
    bricks::schwi::Simulation sim({
        .radio = {
            .rssi_from_distance = [](double distance) { return -30.0 - distance; },
            .reachability_threshold = -40.0,
            .delivery_delay = 5ms,
        },
    });

    const auto phone = sim.add_device_class(
        NodeState{},
        bricks::schwi::on<ButtonPress>([](bricks::schwi::SimContext& ctx, NodeState& self, const ButtonPress& event) {
            ++self.presses;
            ctx.broadcast(std::vector<std::byte>{static_cast<std::byte>(event.value)});
        }));

    const auto receiver_class = sim.add_device_class(
        NodeState{},
        bricks::schwi::on<bricks::schwi::PacketReceived>(
            [](bricks::schwi::SimContext&, NodeState& self, const bricks::schwi::PacketReceived& event) {
                self.received.push_back(static_cast<int>(event.payload.at(0)));
            }));

    const auto sender = sim.add_device(phone);
    const auto receiver = sim.add_device(receiver_class);

    sim.set_position(sender, {0.0, 0.0});
    sim.set_position(receiver, {5.0, 0.0});

    sim.at(10ms, sender, ButtonPress{.value = 7});
    sim.run();

    return sim.state<NodeState>(receiver).received == std::vector<int>{7} ? 0 : 1;
}
```

## Scheduling Model

- `at(time_point, ...)` schedules work at an absolute simulation time.
- `at(duration, ...)` also uses absolute time, measured from simulation start.
- `after(duration, ...)` schedules relative to the current simulation time.
- Scheduling into the past throws `std::invalid_argument`.
- Radio broadcasts are delivered after `radio.delivery_delay`, which defaults to `1ns`.

## Device Classes

- `add_device_class(default_state, handlers...)` creates a reusable device definition.
- `add_device(device_class)` instantiates the definition with its default state.
- `add_device(device_class, override_state)` instantiates it with a different initial state.

## Observability

- `sim.log()` records device creation, moves, broadcasts, deliveries, and drops.
- `sim.trace()` records every scheduled event or action with parent-child links.
- `Config::record` keeps both in memory (`Ram`, the default), streams them to a file (`File`, read back with
  `read_records`) or drops them (`Off`); see [inspection](docs/inspection.md).
- `bricks::schwi::testing::print_log(sim, out)` and `print_trace(sim, out)` dump readable post-run text to an output stream.
- `bricks::schwi::visualization_json(sim)` exports `log()`, `trace()`, device metadata, and radio config as JSON for browser-based inspection.
- `bricks::schwi::visualization_json(sim, naming_registry)` lets callers override exported `state_key`/`event_key` and `state_name`/`event_name` fields explicitly.
- The exported payload uses format id `bricks.schwi.visualization` with schema version `1`.

## Headers

- [`bricks/schwi/core.hpp`](./include/bricks/schwi/core.hpp) contains the simulation core.
- [`bricks/schwi/testing.hpp`](./include/bricks/schwi/testing.hpp) contains small test helpers for log/trace assertions.
- [`bricks/schwi/visualization.hpp`](./include/bricks/schwi/visualization.hpp) contains the JSON export and naming-registry API.
- [`bricks/schwi.hpp`](./include/bricks/schwi.hpp) is the umbrella include that pulls in all three.

## Visualization

`schwi` includes a minimal export path and a standalone inspector UI:

- Export simulation data with `bricks::schwi::visualization_json(sim)`.
- Open [`examples/inspector.html`](./examples/inspector.html) in a browser.
- Paste the exported JSON or load it from a file to inspect timeline, topology, and causality together.

The included [`examples/export_visualization.cpp`](./examples/export_visualization.cpp) shows a small end-to-end flow that writes `schwi_visualization.json`.

From the standalone `schwi` project you can build and run the example directly:

```sh
cmake -S schwi -B /tmp/schwi-build
cmake --build /tmp/schwi-build --target schwi_visualization_export
cd /tmp && /tmp/schwi-build/schwi_visualization_export
```

Then open [`examples/inspector.html`](./examples/inspector.html) and load the generated `schwi_visualization.json` file.

```cpp
#include <bricks/schwi.hpp>
#include <fstream>

// ... build and run a Simulation named sim ...

bricks::schwi::VisualizationNamingRegistry naming;
naming.state_key<MyState>("node");
naming.state<MyState>("node");
naming.event_key<MyEvent>("button-press");
naming.event<MyEvent>("button-press");

std::ofstream out("schwi_visualization.json");
out << bricks::schwi::visualization_json(sim, naming);
```

## Probabilistic objective movement

Use `start_objective_movement` to give each player weighted choices between
objectives, random dwell times, and a speed sampled for each journey:

```cpp
using namespace bricks::schwi;
using namespace std::chrono_literals;

Simulation sim({.seed = 42});
auto players = sim.add_device_class([] { return 0; });
auto player = sim.add_device(players);
ObjectiveMovement movement{
    .objectives = {
        // Position, dwell range in seconds, {destination index, relative weight}.
        {{0, 0},   {5, 15},  {{1, 3}, {2, 1}}},
        {{100, 0}, {10, 30}, {{0, 1}, {2, 2}}},
        {{0, 100}, {10, 30}, {{0, 1}, {1, 2}}},
    },
    .speed = {1.0, 2.5}, // Position units per second.
    .update_interval = 100ms,
};
auto motion = start_objective_movement(sim, player, movement, 10min);
sim.run();
```

- Starting places the device at `initial_objective` (default index zero).
- Outgoing weights are relative: weights 3 and 1 mean probabilities 75% and 25%.
  Zero-weight edges are disabled; no positive outgoing weights means stay there.
- Dwell and speed use uniform sampling. Each arrival, including the initial
  placement, schedules a targeted `ObjectiveReached{objective}` event. Bind it
  with `on<ObjectiveReached>` to simulate interactions at stations.
- Travel follows straight lines with positions updated at `update_interval`.
  Radio calculations and visualization use those positions. Arrival and departure
  timing have up to one update interval of discretization error per visit;
  positions are held fixed between updates. No obstacle avoidance is modeled.
- Duration is relative to the start call and required to be positive. Movement
  never schedules beyond this horizon; a final partial step is included.
  Zero-distance cycles still advance time. Other game events may extend the run.
- `motion.stop()` cancels future movement updates; already queued arrival events
  still dispatch. Discarding the handle leaves movement running. Stop an old
  movement before starting another for the same device or moving it manually.
- `Config::seed` defaults to zero. Identical seeds and setup order reproduce
  movement. Each start obtains a separate random stream, so subsequent players
  do not perturb earlier players. `make_random_engine()` is also available for
  other stochastic simulation components; calls consume streams in setup order.
- Invalid ranges, positions, weights, indices, and intervals throw before starting.

The game example models players moving between a base, enclaves, and a meeting
point, broadcasting when they arrive. Its seed is a command-line argument:

```sh
cmake -S schwi -B /tmp/schwi-build
cmake --build /tmp/schwi-build --target schwi_objective_movement
cd /tmp && /tmp/schwi-build/schwi_objective_movement 42
```

Load `schwi_movement.json` in `examples/inspector.html` to inspect the run.
The movement API is in `bricks/schwi/movement.hpp`, also included by the umbrella header.

### Strategies driven by game state

Set `ObjectiveMovement::strategy` to choose weights from the state at departure.
The callback receives the simulation, player handle, current objective index,
and that objective's default transitions. It returns replacement transitions;
these may include any objective in the model, even ones absent from the defaults.
For example, with application-defined `PlayerState` and `GameState` device states:

```cpp
movement.strategy = [game](const Simulation& current, DeviceHandle player,
                           std::size_t objective,
                           std::span<const ObjectiveTransition> defaults) {
    const auto& self = current.state<PlayerState>(player);
    if (self.carrying_supplies)
        return std::vector<ObjectiveTransition>{{current.state(game).priority_enclave, 1}};

    // Otherwise use the normal weighted routes.
    return std::vector<ObjectiveTransition>{defaults.begin(), defaults.end()};
};
```

The engine samples from those weights using the player's seeded stream. A single
positive destination makes a deterministic choice; several express preferences.
Keep callbacks deterministic for replay: use simulation time and modeled state
rather than wall-clock time or external randomness. The callback can read any
registered device's state or position, so it can model inventory, team roles,
objective ownership, threats, or visit history maintained by arrival handlers.
For strategies with limited knowledge, read only the player's locally known state.

Decisions happen after dwelling and before travel. An empty or all-zero result
means wait and retry every `update_interval` until the movement duration expires.
Without a strategy, an objective with no positive outgoing weights remains
terminal as before. A chosen destination stays fixed throughout that journey;
state changes affect the next decision. Arrival handlers run before the next
strategy evaluation, allowing pickups or deliveries to change subsequent choices.

Returned indices and weights are checked before selection. Invalid output throws
`std::invalid_argument` from `run()`/`run_until()`; callback exceptions propagate as
well, and that movement schedules no further updates. The callback is owned by the
movement; any references it captures must remain valid for the run. The supplied
default-transition span is only valid during the callback.

The runnable `schwi_objective_movement` example includes couriers that return to
base for supplies and explorers that bias their routes toward a priority enclave.
A scheduled game event changes that priority after five minutes. Both strategies
share the objective map while reading each player's own state.

## Periodic movement callbacks

`Simulation::register_movement_callback(device_class, callback)` registers a
callback for one reusable device class. Each call receives the simulation,
device handle, step duration, and that device's `std::any` data, and returns a
velocity in position units per second. Classes without a callback remain
stationary. The callback runs at the start of each interval, and the returned
velocities drive movement until the next interval. Callback objects may hold
mutable captured state; replacing a class callback takes effect on the next tick.
`DeviceClass::handle` identifies the reusable class definition; copies and
instances share it, while separately registered classes have distinct handles
even when they use the same state type. Handles are process-local identities, not
stable IDs for saving or random seeding. It can also be passed directly when
registering a callback.

Set data with
`set_device_data`; the simulation owns it. Data is empty by default, and
`std::any_cast<T&>` provides mutable typed access. Values must be copy-constructible
to be stored in `std::any`; use a `std::shared_ptr<T>` for noncopyable state. A
callback may add devices without invalidating the current data reference. Replacing
the same device's data during its callback preserves the `std::any` object address,
but invalidates references to its contained value. Each callback sees live device
positions, including changes made by earlier callbacks in the same tick. Movement
is integrated before dispatching each event, so radio and input handlers observe
positions at the event time. `Config::minimum_movement_update` defaults to zero
for exact integration; a positive threshold batches elapsed time across events,
with position lag bounded by the fastest device speed times that threshold. Tick
boundaries, the horizon, and calls to `set_position` always flush pending movement.
Movement velocities last only for the current `run_for` call. Calling `run`,
`run_until`, or another `run_for` from a callback throws `std::logic_error`.
Avoid running objective walkers and this callback on the same devices because
both update their positions. Existing typed event handlers and queued
application-defined input events remain available; define an input event type and
schedule it with `sim.at` or `sim.after`.

The `schwi_cpp_game` example is a complete native C++ movement simulation:

```cpp
struct Walker { Position target; };
auto walkers = sim.add_device_class([] { return 0; });
auto vehicles = sim.add_device_class([] { return 0; });
auto device = sim.add_device(walkers);
sim.set_device_data(device, Walker{{10, 0}});
auto step = [](Simulation& current, DeviceHandle device, Simulation::Duration dt,
               std::any& data, double limit) -> Position {
    if (!data.has_value()) return {};
    auto& walker = std::any_cast<Walker&>(data);
    const auto here = current.position(device);
    const double dx = walker.target.x - here.x, dy = walker.target.y - here.y;
    const double distance = std::hypot(dx, dy);
    if (distance == 0) return {};
    const double seconds = std::chrono::duration<double>(dt).count();
    const double speed = std::min(limit, distance / seconds);
    return {speed * dx / distance, speed * dy / distance};
};
sim.register_movement_callback(walkers, [step](Simulation& current, DeviceHandle d, auto dt, std::any& data) {
    return step(current, d, dt, data, 1.0);
});
sim.register_movement_callback(vehicles, [step](Simulation& current, DeviceHandle d, auto dt, std::any& data) {
    return step(current, d, dt, data, 3.0);
});
sim.run_for(5s, 100ms);
```

```sh
cmake -S schwi -B /tmp/schwi-build
cmake --build /tmp/schwi-build --target schwi_cpp_game
cd /tmp && /tmp/schwi-build/schwi_cpp_game 42
```

## Packet processing and congestion

Packet lifecycle logs distinguish `PacketArrived`, `PacketProcessingStarted`,
`PacketProcessingCompleted`, and `PacketQueueOverflow`; radio reachability drops
remain `PacketDropped`. Trace entries show the scheduled packet arrival and any
delayed start or service-completion actions. Inline zero-delay processing runs
inside the arrival event and has no separate scheduled trace item.

`Config::packet_processing` supplies default per-device settings; override a
device with `set_packet_processing_config`. `arrival_to_start_delay` sets the
minimum time from arrival to work start. `service_time` holds the worker after
the handler begins. Backlogged packets start at the later of their own
arrival-plus-delay and the previous service completion, so delay overlaps time
already spent busy. Other scheduled events continue while a worker is busy; the
service time delays only subsequent packet starts for that device. Each device
has an independent FIFO.

```cpp
Config config;
config.packet_processing = {
    .arrival_to_start_delay = 10ms,
    .service_time = 25ms,
    .capacity = 8,
};
Simulation sim(config);
auto receiver_class = sim.add_device_class([] { return 0; });
auto receiver = sim.add_device(receiver_class);
sim.set_packet_processing_config(receiver, {.service_time = 50ms, .capacity = 3});
```

`capacity` is the maximum outstanding count, including the packet in service.
`std::nullopt` means unbounded, and zero rejects every packet. Full queues use
drop-tail and log `PacketQueueOverflow`, distinct from radio `PacketDropped`.
Configuration changes are rejected while any packet is queued or in service.
Both radio-delivered packets and direct `sim.at(..., device, PacketReceived{...})`
events use this queue. Handlers run when work starts, not when the packet arrives
or finishes. If a handler throws, its packet is consumed; configured service time
still elapses before the worker is released, and the exception aborts that run.

With zero delay, zero service, and unlimited capacity, handling stays inline at
the arrival event to preserve existing event ordering. Lifecycle logs distinguish
arrival, processing start/completion, and queue overflow. Trace entries include
packet arrival and scheduled delayed starts/service completions. Inline lifecycle
stages are in the log and reference their arrival event; they are not separate
scheduled trace entries.

Run the burst example to see the first packet wait for its start delay, the next
packet wait behind service, and the third overflow the capacity:

```sh
cmake --build /tmp/schwi-build --target schwi_packet_congestion
/tmp/schwi-build/schwi_packet_congestion
```

## Optional ns-3 radio backend

For Wi-Fi channel access, packet airtime, collisions, and interference, enable
the separately linked ns-3 backend. The default build still uses the original
RSSI/threshold model and does not find, download, or link ns-3. The umbrella header
does not include ns-3.

Install ns-3 **3.44** separately with its Wi-Fi, mobility, and propagation modules.
The tested tag resolves to commit
`43dce6710b8df69685e3479c1d33a571dda714ea`. With Git, CMake, Ninja, and a C++20
compiler installed:

```sh
git clone --branch ns-3.44 --depth 1 \
  https://github.com/nsnam/ns-3-dev-git.git /tmp/ns3-source
cmake -S /tmp/ns3-source -B /tmp/ns3-build -G Ninja \
  -DCMAKE_BUILD_TYPE=Debug \
  -DCMAKE_INSTALL_PREFIX=/tmp/ns3-install \
  '-DNS3_ENABLED_MODULES=wifi;mobility;propagation' \
  -DNS3_EXAMPLES=OFF -DNS3_TESTS=OFF \
  -DNS3_ASSERT=ON -DNS3_LOG=ON
cmake --build /tmp/ns3-build --parallel 4
cmake --install /tmp/ns3-build
```

Then, from this repository's root, point Schwi at that installation:

```sh
cmake -S schwi -B /tmp/schwi-with-ns3-build \
  -DCMAKE_BUILD_TYPE=Debug \
  -DSCHWI_WITH_NS3=ON \
  -DCMAKE_PREFIX_PATH=/tmp/ns3-install
cmake --build /tmp/schwi-with-ns3-build
ctest --test-dir /tmp/schwi-with-ns3-build --output-on-failure
```

Consumers opt into the additional target and header:

```cmake
target_link_libraries(your_target PRIVATE bricks::schwi_ns3)
```

```cpp
#include <bricks/schwi.hpp>
#include <bricks/schwi/ns3_radio.hpp>

bricks::schwi::Simulation sim({
    .seed = 42,
    .radio_backend_factory = bricks::schwi::ns3_radio(),
});
```

Existing device definitions and `ctx.broadcast(...)` calls work with either
backend. Positions are meters. The optional backend defaults to
`Ns3RadioMode::EspNow`: it serializes unencrypted ESP-NOW broadcast action frames
and submits them to
ns-3's original Wi-Fi MAC queue, DCF channel access/backoff, frame exchange, and
`YansWifiPhy` reception machinery. The profile uses 2.4 GHz, 802.11b, 1 Mbps, and a
long preamble. ns-3 determines packet duration, interference from overlapping
signals, and modulation-dependent decoding.
It replaces the legacy `RadioConfig` RSSI callback, reachability threshold, and
fixed delivery delay. Successful PHY receptions enter Schwi's normal packet
processing queue, so application processing delay and overflow remain independent
of radio loss.

`BroadcastSent` records the application broadcast request/enqueue time; actual
transmission can start later after MAC contention. `PacketDelivered` records
successful reception completion. A MAC queue discard logs `PacketDropped` with
null RSSI because no signal was transmitted.

Pass `Ns3RadioConfig` to `ns3_radio(...)` to change channel, transmit power,
receiver noise figure/sensitivity, ESP-NOW version, path loss, fading, or the ns-3
random run. Path loss defaults to Friis free space; `path_loss_exponent` selects
log-distance from the 1 m free-space loss, and `fading_m` adds Nakagami fading
(1 is Rayleigh). See [the radio doc](docs/radio.md) for why and a fitted example.
Defaults are channel 1, 20 dBm transmit power, 7 dB noise figure, and -101 dBm
sensitivity. ESP-NOW v2 is the default, with a 1470-byte application payload
limit; select `EspNowVersion::V1` for the 250-byte limit. The on-air body includes
the vendor action category, Espressif OUI, random field, and versioned vendor
information elements. V2 splits the payload into elements of at most 250 bytes
inside **one** action frame. Modeled airtime includes these bytes plus the
24-byte management header and 4-byte FCS.

Broadcasts use upstream MAC collision avoidance, so overlapping application
requests do not necessarily overlap on air. This does not guarantee delivery:
senders sensing an idle channel at the same instant can still collide.
Group-addressed frames have no receiver ACK or ACK-driven retries; application
acknowledgments remain application traffic.
This is an ESP-NOW frame adapter over ns-3's Wi-Fi model, not Espressif's binary
driver or a board emulator. Driver-specific queues, contention settings, and
scheduling are model assumptions. `YansWifiPhy` models Wi-Fi interference on the
configured channel; it does not add other technologies or adjacent-channel interference.
Use hardware measurements to calibrate parameters before drawing range or
reliability conclusions.

For controlled reference experiments, select `Ns3RadioMode::PhyOnly`. That mode
bypasses MAC carrier sensing/backoff and serializes only each sender's own FIFO.
It uses a synthetic action body with configurable `frame_overhead_bytes`
(default 15); payload plus this overhead must fit 2304 bytes. That setting applies
only to `PhyOnly`, not to actual ESP-NOW serialization. See
[the ESP-NOW/Wi-Fi model notes](docs/esp-now-wifi-model.md) for wire layout,
upstream integration points, and accuracy limits.

Schwi merges its event queue with ns-3's queue rather than advancing either
simulator past pending work in the other. At equal timestamps, Schwi application
events run before radio events. `run_until` and `run_for` therefore retain pending
radio work, and receive handlers can broadcast again without nesting simulator
runs. A fixed seed and device/setup order reproduce a run. ns-3's simulator is
process-global: only one ns-3-backed Schwi simulation may be alive at a time;
destroy it before starting another. Default Schwi simulations remain independent.
A `Simulation` has a stable address and cannot be copied or moved because
scheduled actions refer to it.

The example exports four runs: staggered sends, overlapping requests with carrier
sensing, overlapping requests at hidden terminals, and forced simultaneous
transmission with the PHY-only mode:

```sh
cmake --build /tmp/schwi-with-ns3-build --target schwi_ns3_radio
cd /tmp
/tmp/schwi-with-ns3-build/schwi_ns3_radio
```

The carrier-visible case demonstrates MAC collision avoidance; the hidden-terminal
and PHY-only cases show why competing transmissions can still be lost. The
exported JSON files include the selected backend name for inspection.
With the example's fixed seed and profile, received counts are `2/2` staggered,
`2/2` carrier-visible, `1/2` hidden-terminal, and `0/2` forced PHY-only overlap.

### Comparing the original radio and ESP-NOW

Run the same scenarios against both backends:

```sh
/tmp/schwi-with-ns3-build/tests/schwi_radio_comparison_tests
```

Both runs use seed 42, two senders 20 meters apart, a receiver halfway between
them, default radio settings, and 1470-byte application payloads. Results with
ns-3 3.44:

| Delivery assertion | Original radio | ESP-NOW MAC/PHY |
| --- | --- | --- |
| Two isolated packets arrive within 100 ms | PASS: 2/2 | PASS: 2/2 |
| Two requests 100 microseconds apart arrive within 1 ms | PASS: 2/2 | FAIL: 0/2 |
| Two simultaneous requests both arrive within 100 ms | PASS: 2/2 | FAIL: 0/2 |
| A 40-packet burst arrives within 100 ms | PASS: 40/40 | FAIL: 6/40 |

The original radio independently delivers every above-threshold packet after
1 ns, regardless of packet size or other transmissions. The ESP-NOW model needs
over 12 ms of airtime per frame at this payload size, plus channel access time.
Simultaneous access can collide, and bursts occupy the channel for substantial
time. Exact collision counts depend on the seed, geometry, traffic and profile;
the 100 ms burst count describes progress by that deadline, not eventual loss.

To demonstrate actual test failures, run the **same assertions** against either
backend:

```sh
/tmp/schwi-with-ns3-build/tests/schwi_radio_comparison_tests --legacy-contract original
# All four assertions pass; exit status 0.
/tmp/schwi-with-ns3-build/tests/schwi_radio_comparison_tests --legacy-contract esp-now
# The control passes and three assertions fail; exit status 1 (intentional).
```

These are newly added tests exposing assumptions accepted by the original model;
they are not historical regressions in the existing default-radio tests. Normal
CTest runs verify the paired outcomes and remain green. The enabled build passes
9/9 suites; the build without ns-3 passes 6/6.

The adapter links the installed upstream libraries; it does not vendor ns-3
source. ns-3 is GPLv2, so distributing an executable linked with it carries GPL
obligations. The ordinary Schwi target remains MIT-licensed. See
[the integration notes](docs/radio-model-research.md) for modeling limits and
validation details.
