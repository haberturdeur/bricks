#include "bricks/schwi.hpp"

#include <chrono>
#include <functional>
#include <iostream>
#include <map>
#include <memory>
#include <stdexcept>
#include <type_traits>
#include <vector>

namespace {
using namespace std::chrono_literals;
using namespace bricks::schwi;
static_assert(!std::is_move_constructible_v<Simulation>);

void check(bool condition, const char* message) {
    if (!condition)
        throw std::runtime_error(message);
}

struct Audit {
    std::uint64_t seed = 0;
    std::vector<Simulation::TimePoint> transmissions;
};

// A radio with asynchronous outcomes exercises the same public seam as ns-3,
// without bringing that optional dependency into ordinary Schwi tests.
class DelayedRadio final : public RadioBackend {
  public:
    explicit DelayedRadio(std::shared_ptr<Audit> audit) : m_audit(std::move(audit)) {}
    void initialize(std::uint64_t seed, std::function<void(RadioOutcome)> report) override {
        m_audit->seed = seed;
        m_report = std::move(report);
    }
    void set_position(TimePoint, DeviceHandle device, Position position) override {
        m_positions[device.value] = position;
    }
    void transmit(TimePoint time, DeviceHandle source, std::vector<std::byte> payload) override {
        m_audit->transmissions.push_back(time);
        schedule(time + 5ms, [this, source, payload = std::move(payload)] {
            for (const auto& [id, position] : m_positions) {
                if (id == source.value)
                    continue;
                m_report({source, DeviceHandle{id}, -40.0 - position.x, payload, true});
            }
        });
    }
    std::optional<TimePoint> next_event_time() const override {
        if (m_events.empty())
            return std::nullopt;
        return m_events.begin()->first.first;
    }
    void dispatch_next() override {
        auto event = m_events.extract(m_events.begin());
        event.mapped()();
    }
    std::string_view name() const override {
        return "test-delayed-radio";
    }

  private:
    void schedule(TimePoint time, std::function<void()> action) {
        m_events.emplace(std::pair{time, m_order++}, std::move(action));
    }
    std::shared_ptr<Audit> m_audit;
    std::function<void(RadioOutcome)> m_report;
    std::map<std::size_t, Position> m_positions;
    std::map<std::pair<TimePoint, std::size_t>, std::function<void()>> m_events;
    std::size_t m_order = 0;
};

struct Send {};
struct State {
    bool application_event_ran = false;
    bool received_after_application = false;
    std::vector<Simulation::TimePoint> receptions;
};

void test_merge_horizon_and_processing() {
    auto audit = std::make_shared<Audit>();
    Simulation sim({.seed = 123, .radio_backend_factory = [audit] { return std::make_unique<DelayedRadio>(audit); }});
    check(audit->seed == 123, "simulation seed did not reach radio backend");
    auto nodes = sim.add_device_class(
        [] { return State{}; }, on<Send>([](Context& ctx, State&, const Send&) { ctx.broadcast({std::byte{1}}); }),
        on<PacketReceived>([](Context& ctx, State& state, const PacketReceived&) {
            state.receptions.push_back(ctx.now());
            state.received_after_application = state.application_event_ran;
        }));
    auto sender = sim.add_device(nodes);
    auto receiver = sim.add_device(nodes);
    sim.set_position(sender, {0, 0});
    sim.set_position(receiver, {1, 0});
    sim.at(10ms, sender, Send{});
    sim.at(15ms, [receiver](Simulation& current) { current.state<State>(receiver).application_event_ran = true; });
    sim.run_until(Simulation::TimePoint{12ms});
    check(sim.state<State>(receiver).receptions.empty(), "radio completion crossed the run_until horizon");
    sim.run_until(Simulation::TimePoint{15ms});
    const auto& state = sim.state<State>(receiver);
    check(state.receptions.size() == 1 && state.receptions[0] == Simulation::TimePoint{15ms},
          "pending radio event did not resume at its own timestamp");
    check(state.received_after_application, "same-time radio event preceded application event");
    check(audit->transmissions == std::vector{Simulation::TimePoint{10ms}}, "wrong transmit timestamp");
    check(visualization_json(sim).find("test-delayed-radio") != std::string::npos,
          "visualization omitted the selected backend");
    check(visualization_json(sim).find("reachability_threshold") == std::string::npos &&
              visualization_json(sim).find("delivery_delay") == std::string::npos,
          "visualization exported inactive legacy radio knobs");

    sim.set_packet_processing_config(receiver, {.arrival_to_start_delay = 3ms});
    sim.at(20ms, sender, Send{});
    sim.run();
    check(state.receptions.size() == 2 && state.receptions.back() == Simulation::TimePoint{28ms},
          "radio completion bypassed the packet-processing queue or run stopped too early");
}

void test_invalid_factory() {
    bool rejected = false;
    try {
        Simulation invalid({.radio_backend_factory = [] { return std::unique_ptr<RadioBackend>{}; }});
    } catch (const std::invalid_argument&) {
        rejected = true;
    }
    check(rejected, "null radio factory result was accepted");
}
} // namespace

int main() {
    try {
        test_merge_horizon_and_processing();
        test_invalid_factory();
    } catch (const std::exception& error) {
        std::cerr << "radio backend contract failed: " << error.what() << '\n';
        return 1;
    }
}
