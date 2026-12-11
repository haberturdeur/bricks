#pragma once

#include <bricks/schwi.hpp>
#include <set>
#include <string>
#include <vector>

namespace schwi_playground {
using namespace bricks::schwi;

struct Send { std::string text; int hops = 4; };
struct BrowserBehavior;
struct Node {
    std::string kind;
    std::string name;
    std::string state_json = "null";
    int sent = 0;
    int received = 0;
    int forwarded = 0;
    std::set<std::string> seen;
    std::vector<std::string> messages;
};

struct BrowserBehavior {
    std::function<std::string()> initial;
    std::function<void(Context&, Node&, const Send&)> input;
    std::function<void(Context&, Node&, const PacketReceived&)> packet;
};

inline void transmit(Context& ctx, const std::string& packet) {
    std::vector<std::byte> bytes;
    for (unsigned char c : packet) bytes.push_back(static_cast<std::byte>(c));
    ctx.broadcast(std::move(bytes));
}

// Device behavior lives here, compiled once. Scenarios only instantiate devices,
// position them, and schedule predefined stimuli.
struct PositionFrame { Simulation::TimePoint time; Position position; };
struct MovementData { Position initial; std::vector<PositionFrame> frames; };

// Cubic Hermite interpolation with shape-preserving tangents. The harmonic
// mean keeps each coordinate inside its adjacent keyframe bounds. Holds and
// reversals have zero tangent, and the first/last keyframes start/stop at rest.
inline Position path_position(const MovementData& path, Simulation::TimePoint at) {
    const auto& frames = path.frames;
    if (frames.empty()) return path.initial;
    const auto next = std::upper_bound(frames.begin(), frames.end(), at,
        [](auto t, const PositionFrame& frame) { return t < frame.time; });
    if (next == frames.end()) return frames.back().position;
    const auto right = static_cast<std::size_t>(next - frames.begin()) + 1;
    const auto knot = [&](std::size_t i) {
        return i == 0 ? PositionFrame{Simulation::TimePoint{}, path.initial} : frames[i - 1];
    };
    const auto tangent = [&](std::size_t i) -> Position {
        if (i == 0 || i == frames.size()) return {};
        const auto a = knot(i - 1), b = knot(i), c = knot(i + 1);
        const double left = std::chrono::duration<double>(b.time - a.time).count();
        const double right = std::chrono::duration<double>(c.time - b.time).count();
        const auto slope = [&](double p, double q, double r) {
            const double u = (q - p) / left, v = (r - q) / right;
            if (u == 0 || v == 0 || std::signbit(u) != std::signbit(v)) return 0.0;
            const double w1 = 2 * right + left, w2 = right + 2 * left;
            return (w1 + w2) / (w1 / u + w2 / v);
        };
        return {slope(a.position.x, b.position.x, c.position.x), slope(a.position.y, b.position.y, c.position.y)};
    };
    const auto a = knot(right - 1), b = knot(right);
    const double seconds = std::chrono::duration<double>(b.time - a.time).count();
    const double t = std::clamp(std::chrono::duration<double>(at - a.time).count() / seconds, 0.0, 1.0);
    const double t2 = t * t, t3 = t2 * t;
    const auto u = tangent(right - 1), v = tangent(right);
    const auto coordinate = [&](double p, double q, double m, double n) {
        return (2*t3 - 3*t2 + 1)*p + (t3 - 2*t2 + t)*seconds*m +
               (-2*t3 + 3*t2)*q + (t3 - t2)*seconds*n;
    };
    return {coordinate(a.position.x, b.position.x, u.x, v.x), coordinate(a.position.y, b.position.y, u.y, v.y)};
}

class Playground {
    Simulation sim;
    double threshold;
    double delay;
    std::size_t count = 0;
    std::unordered_map<std::string, BrowserBehavior> definitions;
    static auto time(double ms) {
        if (!std::isfinite(ms) || ms < 0 || ms > 60000)
            throw std::invalid_argument("Time must be between 0 and 60000 ms");
        return Simulation::TimePoint{std::chrono::duration_cast<Simulation::Duration>(std::chrono::duration<double, std::milli>{ms})};
    }
    DeviceHandle handle(int id) const {
        if (id < 0 || static_cast<std::size_t>(id) >= count)
            throw std::invalid_argument("Unknown device");
        return DeviceHandle{static_cast<std::size_t>(id)};
    }
    static void coordinates(double x, double y) {
        if (!std::isfinite(x) || !std::isfinite(y) || std::abs(x) > 10000 || std::abs(y) > 10000)
            throw std::invalid_argument("Coordinates must be finite and within +/-10000");
    }
public:
    Playground(double reachability_threshold, double delivery_delay_ms)
        : sim(Config{.radio = {
              .rssi_from_distance = [](double distance) { return -30.0 - distance; },
              .reachability_threshold = reachability_threshold,
              .delivery_delay = std::chrono::duration_cast<Simulation::Duration>(std::chrono::duration<double, std::milli>{delivery_delay_ms})}}),
          threshold(reachability_threshold), delay(delivery_delay_ms) {
        if (!std::isfinite(threshold) || threshold < -150 || threshold > -30 ||
            !std::isfinite(delay) || delay < 0.1 || delay > 1000)
            throw std::invalid_argument("Invalid radio configuration");
    }
    void registerDeviceDefinition(std::string kind, BrowserBehavior behavior) {
        if (count != 0) throw std::invalid_argument("Register definitions before adding devices");
        if (kind.empty() || kind == "beacon" || kind == "relay" || kind == "receiver")
            throw std::invalid_argument("Custom class names must be nonempty and not shadow built-in classes");
        definitions.insert_or_assign(std::move(kind), std::move(behavior));
    }
    int addDevice(std::string kind, std::string name, double x, double y) {
        coordinates(x, y);
        if (count >= 32) throw std::invalid_argument("Maximum 32 devices");
        if (kind != "beacon" && kind != "relay" && kind != "receiver" && !definitions.contains(kind))
            throw std::invalid_argument("Unknown device class: " + kind);
        const auto behavior = definitions.contains(kind) ? definitions.at(kind) : BrowserBehavior{};
        auto definition = sim.add_device_class(
            [kind, name, behavior] { return Node{.kind = kind, .name = name, .state_json = behavior.initial ? behavior.initial() : "null"}; },
            on<Send>([behavior](Context& ctx, Node& node, const Send& event) {
                if (behavior.input) { ++node.sent; behavior.input(ctx, node, event); return; }
                if (node.kind != "beacon" && node.kind != "relay" && node.kind != "receiver") return;
                ++node.sent;
                const auto key = std::to_string(ctx.self().value) + ":" + std::to_string(node.sent);
                node.seen.insert(key);
                transmit(ctx, key + "|" + std::to_string(event.hops) + "|" + event.text);
            }),
            on<PacketReceived>([behavior](Context& ctx, Node& node, const PacketReceived& event) {
                if (behavior.packet) { ++node.received; behavior.packet(ctx, node, event); return; }
                if (node.kind != "beacon" && node.kind != "relay" && node.kind != "receiver") return;
                if (node.kind == "beacon") return;
                std::string packet;
                for (auto b : event.payload) packet.push_back(static_cast<char>(b));
                const auto first = packet.find('|');
                const auto second = packet.find('|', first + 1);
                if (first == std::string::npos || second == std::string::npos) return;
                const auto key = packet.substr(0, first);
                if (!node.seen.insert(key).second) return;
                ++node.received;
                node.messages.push_back(packet.substr(second + 1));
                if (node.messages.size() > 64) node.messages.erase(node.messages.begin());
                const int hops = std::stoi(packet.substr(first + 1, second - first - 1));
                if (node.kind == "relay" && hops > 0) {
                    ++node.forwarded;
                    transmit(ctx, key + "|" + std::to_string(hops - 1) + "|" + packet.substr(second + 1));
                }
            }));
        sim.register_movement_callback(definition, [](Simulation& current, DeviceHandle device,
                                                     Simulation::Duration dt, std::any& data) -> Position {
            const auto& path = std::any_cast<const MovementData&>(data);
            if (path.frames.empty() || current.now() >= path.frames.back().time) return {};
            const auto target = path_position(path, current.now() + dt);
            const auto here = current.position(device);
            const double seconds = std::chrono::duration<double>(dt).count();
            return {(target.x - here.x) / seconds, (target.y - here.y) / seconds};
        });
        auto device = sim.add_device(definition);
        sim.set_device_data(device, MovementData{.initial = {x, y}});
        sim.set_position(device, {x, y});
        return static_cast<int>(count++);
    }
    void setPacketProcessing(int id, double arrival_delay_ms, double service_ms, int capacity) {
        if (capacity < -1 || capacity > 65536)
            throw std::invalid_argument("Queue capacity must be -1 (unbounded) or 0..65536");
        sim.set_packet_processing_config(handle(id), {
            .arrival_to_start_delay = time(arrival_delay_ms).time_since_epoch(),
            .service_time = time(service_ms).time_since_epoch(),
            .capacity = capacity < 0 ? std::nullopt : std::optional<std::size_t>{static_cast<std::size_t>(capacity)},
        });
    }
    void setKeyframe(double ms, int id, double x, double y) {
        coordinates(x, y);
        const auto target = handle(id);
        const auto when = time(ms);
        if (when < sim.now()) throw std::invalid_argument("Cannot schedule movement in the past");
        auto& path = std::any_cast<MovementData&>(sim.device_data(target));
        if (when == Simulation::TimePoint{}) {
            path.initial = {x, y};
            sim.set_position(target, {x, y});
            return;
        }
        auto& frames = path.frames;
        const auto next = std::lower_bound(frames.begin(), frames.end(), when,
            [](const PositionFrame& frame, auto t) { return frame.time < t; });
        if (next != frames.end() && next->time == when) next->position = {x, y};
        else frames.insert(next, PositionFrame{when, {x, y}});
        if (when == sim.now()) sim.set_position(target, {x, y});
    }
    void scheduleSend(double ms, int id, std::string text, int hops) {
        if (text.size() > 1024 || hops < 0 || hops > 8)
            throw std::invalid_argument("Payload limit is 1024 bytes; hops must be 0..8");
        sim.at(time(ms), handle(id), Send{std::move(text), hops});
    }
    void runUntil(double ms) {
        const auto until = time(ms);
        if (until < sim.now()) throw std::invalid_argument("Rebuild the simulation before seeking backwards");
        // Do not let a callback interval straddle an arrival or a fixed tick boundary.
        while (sim.now() < until) {
            const auto tick = std::chrono::milliseconds{16};
            const auto elapsed = sim.now().time_since_epoch();
            auto end = std::min(until, Simulation::TimePoint{(elapsed / tick + 1) * tick});
            for (std::size_t i = 0; i < count; ++i) {
                const auto& frames = std::any_cast<const MovementData&>(sim.device_data(DeviceHandle{i})).frames;
                for (const auto& frame : frames)
                    if (frame.time > sim.now() && frame.time < end) end = frame.time;
            }
            const auto duration = end - sim.now();
            sim.run_for(duration, duration);
        }
        sim.run_until(until);
    }
    std::string snapshot() const {
        struct QueueCounts { std::size_t arrived = 0, started = 0, completed = 0, overflow = 0; };
        std::vector<QueueCounts> queues(count);
        for (const auto& entry : sim.log()) {
            if (entry.target.value >= count || entry.time > sim.now()) continue;
            auto& q = queues[entry.target.value];
            switch (entry.kind) {
                case LogEntry::Kind::PacketArrived: ++q.arrived; break;
                case LogEntry::Kind::PacketProcessingStarted: ++q.started; break;
                case LogEntry::Kind::PacketProcessingCompleted: ++q.completed; break;
                case LogEntry::Kind::PacketQueueOverflow: ++q.overflow; break;
                default: break;
            }
        }
        std::string out = "{\"time\":";
        detail::append_json_number(out, std::chrono::duration<double, std::milli>(sim.now().time_since_epoch()).count());
        out += ",\"range\":";
        detail::append_json_number(out, -30.0 - threshold);
        out += ",\"devices\":[";
        for (std::size_t i = 0; i < count; ++i) {
            if (i) out += ',';
            const auto& n = sim.state<Node>(DeviceHandle{i});
            const auto p = sim.position(DeviceHandle{i});
            out += "{\"id\":" + std::to_string(i) + ",\"kind\":";
            detail::append_json_string(out, n.kind);
            out += ",\"state\":" + n.state_json;
            out += ",\"name\":";
            detail::append_json_string(out, n.name);
            out += ",\"x\":"; detail::append_json_number(out, p.x);
            out += ",\"y\":"; detail::append_json_number(out, p.y);
            out += ",\"sent\":" + std::to_string(n.sent) + ",\"received\":" + std::to_string(n.received);
            out += ",\"forwarded\":" + std::to_string(n.forwarded);
            const auto config = sim.packet_processing_config(DeviceHandle{i});
            const auto& q = queues[i];
            out += ",\"processing\":{\"arrivalDelay\":";
            detail::append_json_number(out, std::chrono::duration<double, std::milli>(config.arrival_to_start_delay).count());
            out += ",\"serviceTime\":";
            detail::append_json_number(out, std::chrono::duration<double, std::milli>(config.service_time).count());
            out += ",\"capacity\":" + (config.capacity ? std::to_string(*config.capacity) : "null") + "}";
            out += ",\"queue\":{\"arrived\":" + std::to_string(q.arrived) + ",\"started\":" + std::to_string(q.started);
            out += ",\"completed\":" + std::to_string(q.completed) + ",\"overflow\":" + std::to_string(q.overflow);
            out += ",\"waiting\":" + std::to_string(q.arrived - q.overflow - q.started);
            out += ",\"outstanding\":" + std::to_string(q.arrived - q.overflow - q.completed);
            out += ",\"busy\":" + std::string(q.started > q.completed ? "true" : "false") + "},\"messages\":[";
            for (std::size_t j = 0; j < n.messages.size(); ++j) {
                if (j) out += ',';
                detail::append_json_string(out, n.messages[j]);
            }
            out += "]}";
        }
        out += "],\"log\":[";
        bool comma = false;
        const auto& logs = sim.log();
        const auto begin = logs.size() > 400 ? logs.size() - 400 : 0;
        for (std::size_t i = begin; i < logs.size(); ++i) {
            const auto& entry = logs[i];
            if (entry.time > sim.now()) continue;
            if (comma) out += ',';
            comma = true;
            out += "{\"kind\":";
            detail::append_json_string(out, bricks::schwi::testing::detail::log_kind_name(entry.kind));
            out += ",\"time\":";
            detail::append_json_number(out, std::chrono::duration<double, std::milli>(entry.time.time_since_epoch()).count());
            out += ",\"source\":" + std::to_string(entry.source.value);
            out += ",\"target\":" + std::to_string(entry.target.value);
            out += ",\"rssi\":"; detail::append_json_number(out, entry.rssi);
            out += ",\"cause\":";
            out += entry.caused_by_event_id ? std::to_string(*entry.caused_by_event_id) : "null";
            out += '}';
        }
        return out + "]}";
    }
    std::string readEvents(std::size_t from) const {
        const auto& log = sim.log();
        if (from > log.size()) throw std::invalid_argument("Event cursor outside log");
        std::string out = "{\"next\":" + std::to_string(log.size()) + ",\"events\":[";
        for (std::size_t i = from; i < log.size(); ++i) {
            if (i != from) out += ',';
            const auto& entry = log[i];
            out += "{\"id\":\"" + std::to_string(i) + "\",\"kind\":";
            detail::append_json_string(out, testing::detail::log_kind_name(entry.kind));
            out += ",\"time\":";
            detail::append_json_number(out, std::chrono::duration<double, std::milli>(entry.time.time_since_epoch()).count());
            out += ",\"source\":" + std::to_string(entry.source.value) + ",\"target\":" + std::to_string(entry.target.value);
            out += ",\"rssi\":"; detail::append_json_number(out, entry.rssi);
            out += ",\"payloadSize\":" + std::to_string(entry.payload_size) + ",\"cause\":";
            out += entry.caused_by_event_id ? std::to_string(*entry.caused_by_event_id) : "null";
            if (entry.position) {
                out += ",\"position\":{\"x\":"; detail::append_json_number(out, entry.position->x);
                out += ",\"y\":"; detail::append_json_number(out, entry.position->y); out += '}';
            }
            out += '}';
        }
        return out + "]}";
    }
    std::string exportJson() const { return visualization_json(sim); }
};
} // namespace schwi_playground
