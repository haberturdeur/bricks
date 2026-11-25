#include <bricks/schwi.hpp>

#include <cassert>
#include <vector>

using namespace bricks::schwi;
using namespace std::chrono_literals;

struct Received {
    std::vector<std::pair<Simulation::TimePoint, int>> packets;
};

static PacketReceived packet(DeviceHandle source, int sequence) {
    return {.source = source, .rssi = -40.0, .payload = {std::byte(sequence)}};
}

int main() {
    Simulation sim;
    auto receiver_class = sim.add_device_class([] { return Received{}; },
        on<PacketReceived>([](Context& ctx, Received& state, const PacketReceived& received) {
            state.packets.emplace_back(ctx.now(), std::to_integer<int>(received.payload.front()));
        }));
    auto slow = sim.add_device(receiver_class);
    auto fast = sim.add_device(receiver_class);
    sim.set_packet_processing_config(slow, {.arrival_to_start_delay = 2ms, .service_time = 5ms, .capacity = 2});

    sim.at(0ms, slow, packet({}, 1));
    sim.at(1ms, slow, packet({}, 2));
    sim.at(2ms, slow, packet({}, 3)); // capacity includes in-service; this overflows
    sim.at(0ms, fast, packet({}, 7));
    sim.at(1ms, fast, packet({}, 8));
    sim.at(2ms, fast, packet({}, 9));
    bool config_change_rejected = false;
    bool unrelated_event_ran = false;
    sim.at(500us, [&](Simulation& current) {
        try { current.set_packet_processing_config(slow, {}); }
        catch (const std::logic_error&) { config_change_rejected = true; }
    });
    sim.at(3ms, [&](Simulation&) { unrelated_event_ran = true; });
    sim.run();

    const auto& slow_packets = sim.state<Received>(slow).packets;
    assert(slow_packets.size() == 2);
    assert(slow_packets[0].first == Simulation::TimePoint{} + 2ms && slow_packets[0].second == 1);
    assert(slow_packets[1].first == Simulation::TimePoint{} + 7ms && slow_packets[1].second == 2);
    assert(config_change_rejected);
    assert(unrelated_event_ran);
    const auto& fast_packets = sim.state<Received>(fast).packets;
    assert(fast_packets.size() == 3);
    assert(fast_packets[0].first == Simulation::TimePoint{} && fast_packets[1].first == Simulation::TimePoint{} + 1ms);
    assert(fast_packets[2].first == Simulation::TimePoint{} + 2ms);

    std::vector<Simulation::TimePoint> starts;
    std::vector<Simulation::TimePoint> completions;
    int overflows = 0;
    for (const auto& entry : sim.log()) {
        if (entry.target != slow.raw) continue;
        if (entry.kind == LogEntry::Kind::PacketProcessingStarted) starts.push_back(entry.time);
        if (entry.kind == LogEntry::Kind::PacketProcessingCompleted) completions.push_back(entry.time);
        if (entry.kind == LogEntry::Kind::PacketQueueOverflow) ++overflows;
    }
    assert((starts == std::vector{Simulation::TimePoint{} + 2ms, Simulation::TimePoint{} + 7ms}));
    assert((completions == std::vector{Simulation::TimePoint{} + 7ms, Simulation::TimePoint{} + 12ms}));
    assert(overflows == 1);
    assert(testing::any_trace_entry(sim, [](const TraceEntry& trace) {
        return trace.event_type_name.find("PacketProcessingStartTag") != std::string::npos;
    }));
    assert(testing::any_trace_entry(sim, [](const TraceEntry& trace) {
        return trace.event_type_name.find("PacketProcessingCompleteTag") != std::string::npos;
    }));
    assert(testing::any_trace_entry(sim, [](const TraceEntry& trace) {
        return trace.event_type_name.find("PacketReceived") != std::string::npos;
    }));

    // Zero-capacity queues reject packets; radio delivery and queue overflow remain distinct.
    Simulation zero_capacity;
    auto zero_class = zero_capacity.add_device_class([] { return 0; });
    auto zero = zero_capacity.add_device(zero_class);
    zero_capacity.set_packet_processing_config(zero, {.capacity = 0});
    zero_capacity.at(0ms, zero, packet({}, 1));
    zero_capacity.run();
    assert(testing::any_log_entry(zero_capacity, [](const LogEntry& entry) {
        return entry.kind == LogEntry::Kind::PacketQueueOverflow;
    }));

    // Service completion is queued before the handler runs, so an exception consumes
    // that packet but releases the worker at its scheduled completion time.
    Simulation throwing;
    int calls = 0;
    auto throwing_class = throwing.add_device_class([] { return 0; },
        on<PacketReceived>([&calls](Context& ctx, int&, const PacketReceived& received) {
            ++calls;
            if (calls == 1) throw std::runtime_error("packet handler failure");
            assert(ctx.now() == Simulation::TimePoint{} + 5ms);
            (void)received;
        }));
    auto throwing_device = throwing.add_device(throwing_class);
    throwing.set_packet_processing_config(throwing_device, {.service_time = 5ms, .capacity = 2});
    throwing.at(0ms, throwing_device, packet({}, 1));
    bool handler_threw = false;
    try { throwing.run_until(Simulation::TimePoint{}); }
    catch (const std::runtime_error&) { handler_threw = true; }
    assert(handler_threw && calls == 1);
    throwing.at(1ms, throwing_device, packet({}, 2));
    throwing.run_until(Simulation::TimePoint{} + 10ms);
    assert(calls == 2);

    // Physical broadcasts still use radio reachability/delay, then receiver lag and capacity.
    Simulation radio_sim({.radio = {.rssi_from_distance = [](double distance) { return -distance; },
                                    .reachability_threshold = -15.0,
                                    .delivery_delay = 1ms}});
    struct Burst {};
    auto sender_class = radio_sim.add_device_class([] { return 0; },
        on<Burst>([](Context& ctx, int&, const Burst&) {
            ctx.broadcast({std::byte{1}});
            ctx.broadcast({std::byte{2}});
        }));
    auto radio_receiver_class = radio_sim.add_device_class([] { return Received{}; },
        on<PacketReceived>([](Context& ctx, Received& state, const PacketReceived& received) {
            state.packets.emplace_back(ctx.now(), std::to_integer<int>(received.payload.front()));
        }));
    auto radio_sender = radio_sim.add_device(sender_class);
    auto radio_receiver = radio_sim.add_device(radio_receiver_class);
    auto far_receiver = radio_sim.add_device(radio_receiver_class);
    radio_sim.set_position(radio_sender, {0, 0});
    radio_sim.set_position(radio_receiver, {10, 0});
    radio_sim.set_position(far_receiver, {100, 0});
    radio_sim.set_packet_processing_config(radio_receiver,
        {.arrival_to_start_delay = 2ms, .service_time = 1ms, .capacity = 1});
    radio_sim.at(0ms, radio_sender, Burst{});
    radio_sim.run();
    const auto& radio_packets = radio_sim.state<Received>(radio_receiver).packets;
    assert(radio_packets.size() == 1 && radio_packets.front().first == Simulation::TimePoint{} + 3ms);
    int deliveries = 0, radio_drops = 0, arrivals = 0, queue_overflows = 0;
    for (const auto& entry : radio_sim.log()) {
        deliveries += entry.kind == LogEntry::Kind::PacketDelivered;
        radio_drops += entry.kind == LogEntry::Kind::PacketDropped;
        arrivals += entry.kind == LogEntry::Kind::PacketArrived;
        queue_overflows += entry.kind == LogEntry::Kind::PacketQueueOverflow;
    }
    assert(deliveries == 2 && radio_drops == 2 && arrivals == 2 && queue_overflows == 1);
    const auto json = visualization_json(radio_sim);
    assert(json.find("PacketQueueOverflow") != std::string::npos);
    assert(json.find("arrival_to_start_delay_ns") != std::string::npos);

    // Mutable event-handler captures persist, and a handler may add devices safely.
    Simulation handlers;
    std::function<void()> add_device;
    auto handler_class = handlers.add_device_class([] { return 0; },
        on<PacketReceived>([&](Context&, int&, const PacketReceived&) { if (add_device) add_device(); }),
        on<PacketReceived>([count = 0](Context&, int& state, const PacketReceived&) mutable { state = ++count; }));
    auto handler_device = handlers.add_device(handler_class);
    add_device = [&] { handlers.add_device(handler_class); };
    handlers.at(0ms, handler_device, packet({}, 1));
    handlers.at(0ms, handler_device, packet({}, 2));
    handlers.run();
    assert(handlers.state<int>(handler_device) == 2);
    int added_devices = 0;
    for (const auto& entry : handlers.log()) if (entry.kind == LogEntry::Kind::DeviceAdded) ++added_devices;
    assert(added_devices == 3);

    // A completion already queued at a timestamp runs before a later same-time arrival.
    Simulation same_time;
    struct SameTimeState { std::vector<Simulation::TimePoint> starts; };
    auto same_time_class = same_time.add_device_class([] { return SameTimeState{}; },
        on<PacketReceived>([](Context& ctx, SameTimeState& state, const PacketReceived& received) {
            state.starts.push_back(ctx.now());
            if (std::to_integer<int>(received.payload.front()) == 1)
                ctx.at(5ms, ctx.self(), packet(ctx.self(), 2));
        }));
    auto same_time_device = same_time.add_device(same_time_class);
    same_time.set_packet_processing_config(same_time_device, {.service_time = 5ms, .capacity = 1});
    same_time.at(0ms, same_time_device, packet({}, 1));
    same_time.run();
    assert((same_time.state<SameTimeState>(same_time_device).starts ==
            std::vector{Simulation::TimePoint{}, Simulation::TimePoint{} + 5ms}));

    bool invalid_config = false;
    try { Simulation invalid({.packet_processing = {.service_time = -1ms}}); }
    catch (const std::invalid_argument&) { invalid_config = true; }
    assert(invalid_config);

    bool overflow_time = false;
    Simulation time_overflow;
    auto overflow_class = time_overflow.add_device_class([] { return 0; });
    auto overflow_device = time_overflow.add_device(overflow_class);
    time_overflow.set_packet_processing_config(overflow_device, {.arrival_to_start_delay = 1ms});
    const auto near_max = Simulation::TimePoint::max() - 500us;
    time_overflow.at(near_max, overflow_device, packet({}, 1));
    try { time_overflow.run_until(near_max); } catch (const std::overflow_error&) { overflow_time = true; }
    assert(overflow_time);
}
