#pragma once

#include <cassert>
#include <algorithm>
#include <any>
#include <atomic>
#include <charconv>
#include <chrono>
#include <cmath>
#include <compare>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <filesystem>
#include <fstream>
#include <functional>
#include <memory>
#include <map>
#include <optional>
#include <queue>
#include <random>
#include <stdexcept>
#include <type_traits>
#include <typeindex>
#include <tuple>
#include <typeinfo>
#include <unordered_map>
#include <utility>
#include <vector>
#include <sstream>
#include <string>
#include <string_view>

namespace bricks::schwi {

/**
 * @brief Stable identifier for a device registered in a simulation.
 */
struct DeviceHandle {
    std::size_t value = 0;

    auto operator<=>(const DeviceHandle&) const = default;
};

/** Stable identity for one reusable DeviceClass definition. */
struct DeviceClassHandle {
    std::uint64_t value = 0;
    auto operator<=>(const DeviceClassHandle&) const = default;
};

namespace detail {
inline DeviceClassHandle next_device_class_handle() {
    static std::atomic<std::uint64_t> next{1};
    return {next.fetch_add(1, std::memory_order_relaxed)};
}
} // namespace detail

/**
 * @brief Strongly typed handle for a device whose state type is known.
 */
template <typename State> struct TypedDeviceHandle {
    DeviceHandle raw{};

    operator DeviceHandle() const {
        return raw;
    }

    auto operator<=>(const TypedDeviceHandle&) const = default;
};

/**
 * @brief Cartesian position used for radio reachability calculations.
 */
struct Position {
    double x = 0.0;
    double y = 0.0;
};

/**
 * @brief Unique identifier assigned to each scheduled item in the trace.
 */
using EventId = std::uint64_t;

/**
 * @brief Synthetic event delivered when a broadcast reaches another device.
 */
struct PacketReceived {
    DeviceHandle source{};
    double rssi = 0.0;
    std::vector<std::byte> payload;
};

/**
 * @brief Operational log entry emitted as the simulation runs.
 */
struct LogEntry {
    enum class Kind {
        DeviceAdded,
        DeviceMoved,
        TargetedEventDispatched,
        GlobalEventDispatched,
        BroadcastSent,
        PacketDelivered,
        PacketDropped,
        PacketArrived,
        PacketQueueOverflow,
        PacketProcessingStarted,
        PacketProcessingCompleted,
    };

    using TimePoint = std::chrono::steady_clock::time_point;

    Kind kind{};
    TimePoint time{};
    DeviceHandle source{};
    DeviceHandle target{};
    DeviceHandle peer{};
    double rssi = 0.0;
    std::size_t payload_size = 0;
    std::optional<Position> position;
    std::optional<EventId> caused_by_event_id;
};

/**
 * @brief Scheduling trace entry for a targeted event, global event, or action.
 */
struct TraceEntry {
    enum class Kind {
        TargetedEvent,
        GlobalEvent,
        Action,
    };

    using TimePoint = std::chrono::steady_clock::time_point;

    EventId id = 0;
    std::optional<EventId> parent_id;
    TimePoint time{};
    Kind kind{};
    std::optional<DeviceHandle> target;
    std::type_index event_type = std::type_index(typeid(void));
    std::string event_type_name;
};

/**
 * @brief Radio propagation knobs used by broadcast delivery.
 */
struct RadioConfig {
    std::function<double(double)> rssi_from_distance = [](double distance) {
        return -30.0 - 20.0 * std::log10(std::max(distance, 1.0));
    };
    double reachability_threshold = -75.0;
    std::chrono::steady_clock::duration delivery_delay = std::chrono::nanoseconds{1};
};

/** A completed reception reported by an optional radio implementation. */
struct RadioOutcome {
    DeviceHandle source{};
    DeviceHandle target{};
    double rssi = 0.0;
    std::vector<std::byte> payload;
    bool received = false;
};

/**
 * Optional radio implementation sharing the simulation's timeline.
 *
 * Transmissions are submitted at absolute simulation times. Position changes
 * must be visible to the next dispatch, including events already pending at that
 * timestamp. next_event_time() includes every pending radio operation;
 * dispatch_next() executes exactly one.
 * Reports are synchronous with that dispatch, never from another thread.
 * Schwi application events precede radio events at the same timestamp.
 */
class RadioBackend {
  public:
    using TimePoint = std::chrono::steady_clock::time_point;
    virtual ~RadioBackend() = default;
    virtual void initialize(std::uint64_t seed, std::function<void(RadioOutcome)> report) = 0;
    virtual void set_position(TimePoint time, DeviceHandle device, Position position) = 0;
    virtual void transmit(TimePoint time, DeviceHandle source, std::vector<std::byte> payload) = 0;
    [[nodiscard]] virtual std::optional<TimePoint> next_event_time() const = 0;
    virtual void dispatch_next() = 0;
    [[nodiscard]] virtual std::string_view name() const = 0;
};

/**
 * @brief Top-level simulation configuration.
 */
struct Config {
    RadioConfig radio{};
    std::uint64_t seed = 0;
    std::chrono::steady_clock::duration minimum_movement_update = std::chrono::steady_clock::duration::zero();
    struct PacketProcessing {
        std::chrono::steady_clock::duration arrival_to_start_delay{};
        std::chrono::steady_clock::duration service_time{};
        std::optional<std::size_t> capacity{};
    } packet_processing{};
    // Empty selects the original RSSI/threshold radio, without any extra work.
    std::function<std::unique_ptr<RadioBackend>()> radio_backend_factory{};
    // Where the log and trace go (schwi/docs/inspection.md). `Ram` keeps them in memory for `log()`, `trace()` and
    // their readers; `File` streams them to `record_file` (`read_records` reads it back) and keeps memory for pending
    // work only; `Off` keeps nothing. `log()` and `trace()` are empty unless `Ram`.
    enum class Record { Off, Ram, File };
    Record record = Record::Ram;
    std::filesystem::path record_file{}; ///< For `Record::File`: the file the entries are written to, replaced.
};
using PacketProcessingConfig = Config::PacketProcessing;

/** The entries of a record file (`Config::Record::File`), in the order they were written. */
struct Records {
    std::vector<LogEntry> log;
    /// Trace entries as written; `event_type` is `void` (a type can't be read back), `event_type_name` is kept.
    std::vector<TraceEntry> trace;
};

namespace detail {
inline void write_double(std::ostream& out, double value) {
    char buffer[32];
    const auto end = std::to_chars(buffer, buffer + sizeof buffer, value).ptr;
    out.write(buffer, end - buffer);
}

inline double read_double(const std::string& text) {
    double value = 0.0;
    std::from_chars(text.data(), text.data() + text.size(), value);
    return value;
}

template <typename T> void write_optional(std::ostream& out, const std::optional<T>& value) {
    if (value)
        out << *value;
    else
        out << '-';
}

inline std::optional<std::uint64_t> read_optional(const std::string& text) {
    if (text == "-")
        return std::nullopt;

    return std::stoull(text);
}
} // namespace detail

/** One line of a record file: `L`, kind, time, source, target, peer, RSSI, payload size, position, cause. */
inline void write_record(std::ostream& out, const LogEntry& entry) {
    out << "L " << static_cast<int>(entry.kind) << ' ' << entry.time.time_since_epoch().count() << ' '
        << entry.source.value << ' ' << entry.target.value << ' ' << entry.peer.value << ' ';
    detail::write_double(out, entry.rssi);
    out << ' ' << entry.payload_size << ' ';

    if (entry.position) {
        detail::write_double(out, entry.position->x);
        out << ',';
        detail::write_double(out, entry.position->y);
    } else {
        out << '-';
    }

    out << ' ';
    detail::write_optional(out, entry.caused_by_event_id);
    out << '\n';
}

/** One line of a record file: `T`, id, parent, time, kind, target, then the event type's name to the line's end. */
inline void write_record(std::ostream& out, const TraceEntry& entry) {
    out << "T " << entry.id << ' ';
    detail::write_optional(out, entry.parent_id);
    out << ' ' << entry.time.time_since_epoch().count() << ' ' << static_cast<int>(entry.kind) << ' ';

    if (entry.target)
        out << entry.target->value;
    else
        out << '-';

    out << ' ' << entry.event_type_name << '\n';
}

/** Reads back a record file written with `Config::Record::File`. */
inline Records read_records(const std::filesystem::path& path) {
    std::ifstream in(path);

    if (!in)
        throw std::invalid_argument("cannot open the record file " + path.string());

    Records out;
    std::string line;

    while (std::getline(in, line)) {
        std::istringstream fields(line);
        std::string tag;
        fields >> tag;

        if (tag == "L") {
            int kind = 0;
            std::chrono::steady_clock::rep time = 0;
            std::string rssi, position, cause;
            LogEntry entry;
            fields >> kind >> time >> entry.source.value >> entry.target.value >> entry.peer.value >> rssi >>
                entry.payload_size >> position >> cause;
            entry.kind = static_cast<LogEntry::Kind>(kind);
            entry.time = LogEntry::TimePoint(std::chrono::steady_clock::duration(time));
            entry.rssi = detail::read_double(rssi);

            if (position != "-") {
                const auto comma = position.find(',');
                entry.position = Position{.x = detail::read_double(position.substr(0, comma)),
                                          .y = detail::read_double(position.substr(comma + 1))};
            }

            entry.caused_by_event_id = detail::read_optional(cause);
            out.log.push_back(std::move(entry));
        } else if (tag == "T") {
            int kind = 0;
            std::chrono::steady_clock::rep time = 0;
            std::string parent, target;
            TraceEntry entry;
            fields >> entry.id >> parent >> time >> kind >> target;
            entry.parent_id = detail::read_optional(parent);
            entry.time = TraceEntry::TimePoint(std::chrono::steady_clock::duration(time));
            entry.kind = static_cast<TraceEntry::Kind>(kind);

            if (target != "-")
                entry.target = DeviceHandle{.value = static_cast<std::size_t>(std::stoull(target))};

            fields >> std::ws;
            std::getline(fields, entry.event_type_name);
            out.trace.push_back(std::move(entry));
        }
    }

    return out;
}

namespace detail {
template <typename T> constexpr std::string_view type_name();
} // namespace detail

struct VisualizationNamingRegistry;

/**
 * @brief Event subscription produced by @ref on and consumed by @ref Simulation::add_device_class.
 */
template <typename Event, typename Fn> struct EventBinding {
    using event_type = Event;
    using fn_type = std::decay_t<Fn>;

    fn_type fn;
};

/**
 * @brief Bind an event type to a device handler.
 *
 * Handlers must be invocable as `(Context&, State&, const Event&)`.
 */
template <typename Event, typename Fn> EventBinding<Event, Fn> on(Fn&& fn) {
    return EventBinding<Event, Fn>{std::forward<Fn>(fn)};
}

/**
 * @brief Reusable device definition consisting of a state factory and handlers.
 */
template <typename State, typename... Bindings> struct DeviceClass {
    using state_type = State;

    /** Stable identity shared by copies of this class definition and its instances. */
    DeviceClassHandle handle{};

    struct FactoryConcept {
        virtual ~FactoryConcept() = default;
        virtual State create() = 0;
    };

    template <typename Factory> struct FactoryModel final : FactoryConcept {
        Factory factory;

        explicit FactoryModel(Factory factory) : factory(std::move(factory)) {}

        State create() override {
            return std::invoke(factory);
        }
    };

    std::shared_ptr<FactoryConcept> factory;
    std::tuple<Bindings...> bindings;
};

class Simulation;

/**
 * @brief Per-handler view of the running simulation.
 *
 * The context exposes the current time and device handle, plus helpers for
 * radio transmission, movement, and scheduling follow-up work.
 */
class Context {
  public:
    using TimePoint = std::chrono::steady_clock::time_point;
    using Duration = std::chrono::steady_clock::duration;

    Context(Simulation& sim, DeviceHandle current) : m_sim(sim), m_current(current) {}

    /**
     * @brief Current simulation time.
     */
    [[nodiscard]] TimePoint now() const;
    /**
     * @brief Handle of the device whose handler is currently running.
     */
    [[nodiscard]] DeviceHandle self() const {
        return m_current;
    }

    /**
     * @brief Broadcast a payload to all reachable peers.
     */
    void broadcast(std::vector<std::byte> payload);
    /**
     * @brief Move the current device to a new position.
     */
    void move_to(Position position);
    /**
     * @brief Read the current position of another device.
     */
    [[nodiscard]] Position position(DeviceHandle handle) const;

    /**
     * @brief Schedule a targeted event at an absolute simulation time.
     */
    template <typename Event> void at(TimePoint when, DeviceHandle target, Event event);

    /**
     * @brief Schedule a targeted event at an absolute duration since time zero.
     */
    template <typename Rep, typename Period, typename Event>
    void at(std::chrono::duration<Rep, Period> when, DeviceHandle target, Event event);

    /**
     * @brief Schedule a global event at an absolute simulation time.
     */
    template <typename Event> void at(TimePoint when, Event event);

    /**
     * @brief Schedule a global event at an absolute duration since time zero.
     */
    template <typename Rep, typename Period, typename Event>
    void at(std::chrono::duration<Rep, Period> when, Event event);

    /**
     * @brief Schedule a targeted event relative to the current simulation time.
     */
    template <typename Event> void after(Duration delay, DeviceHandle target, Event event);

    /**
     * @brief Schedule a global event relative to the current simulation time.
     */
    template <typename Event> void after(Duration delay, Event event);

  private:
    Simulation& m_sim;
    DeviceHandle m_current;
};

/**
 * @brief Discrete-event host-side simulator for device interactions.
 *
 * Devices own arbitrary runtime state stored behind move-only type erasure and
 * receive typed events through bindings registered with @ref add_device_class.
 */
class Simulation {
  public:
    using Clock = std::chrono::steady_clock;
    using TimePoint = Clock::time_point;
    using Duration = Clock::duration;

    /**
     * @brief Create a simulation with optional radio configuration overrides.
     */
    explicit Simulation(Config config = {}) : m_config(std::move(config)), m_random(m_config.seed) {
        if (m_config.minimum_movement_update < Duration::zero())
            throw std::invalid_argument("minimum movement update must be nonnegative");

        _validate_packet_processing_config(m_config.packet_processing);
        if (m_config.record == Config::Record::File) {
            m_record_file.open(m_config.record_file, std::ios::out | std::ios::trunc);
            if (!m_record_file)
                throw std::invalid_argument("cannot open the record file " + m_config.record_file.string());
        }

        if (m_config.radio_backend_factory) {
            m_radio_backend = m_config.radio_backend_factory();
            if (!m_radio_backend)
                throw std::invalid_argument("radio backend factory returned null");

            m_radio_backend->initialize(m_config.seed,
                                        [this](RadioOutcome outcome) { _report_radio_outcome(std::move(outcome)); });
        }
    }

    // Scheduled actions and backend callbacks refer to this simulation's address.
    Simulation(const Simulation&) = delete;
    Simulation& operator=(const Simulation&) = delete;
    Simulation(Simulation&&) = delete;
    Simulation& operator=(Simulation&&) = delete;

    /** @brief Create an independent deterministic random stream for a simulation component. */
    [[nodiscard]] std::mt19937_64 make_random_engine() {
        return std::mt19937_64{m_random()};
    }

    /**
     * @brief Add a reusable device definition backed by a state factory and one or more event bindings.
     */
    template <typename Factory, typename... Bindings> auto add_device_class(Factory&& factory, Bindings&&... bindings) {
        static_assert(std::is_invocable_v<Factory&>, "Factory must be callable with no arguments");
        using State = std::remove_cvref_t<std::invoke_result_t<Factory&>>;
        using DeviceClassT = DeviceClass<State, std::decay_t<Bindings>...>;
        using FactoryModelT = typename DeviceClassT::template FactoryModel<std::decay_t<Factory>>;

        return DeviceClassT{
            .handle = detail::next_device_class_handle(),
            .factory = std::make_shared<FactoryModelT>(std::forward<Factory>(factory)),
            .bindings = std::tuple<std::decay_t<Bindings>...>{std::forward<Bindings>(bindings)...},
        };
    }

    /**
     * @brief Instantiate a device from a reusable device definition.
     */
    template <typename State, typename... Bindings>
    TypedDeviceHandle<State> add_device(const DeviceClass<State, Bindings...>& device_class) {
        return TypedDeviceHandle<State>{.raw = _instantiate_device(device_class.factory->create(),
                                                                   device_class.bindings, device_class.handle,
                                                                   std::index_sequence_for<Bindings...>{})};
    }

    using MovementCallback = std::function<Position(Simulation&, DeviceHandle, Duration, std::any&)>;

    /** Register a persistent callback for one device class. */
    void register_movement_callback(DeviceClassHandle class_handle, MovementCallback callback) {
        if (!callback)
            throw std::invalid_argument("movement callback must not be null");

        m_movement_callbacks[class_handle] = std::make_shared<MovementCallback>(std::move(callback));
    }

    template <typename State, typename... Bindings>
    void register_movement_callback(const DeviceClass<State, Bindings...>& device_class, MovementCallback callback) {
        register_movement_callback(device_class.handle, std::move(callback));
    }

    /** Replace the simulation-owned per-device callback data. */
    void set_device_data(DeviceHandle handle, std::any data) {
        *_device_at(handle).data = std::move(data);
    }

    /** Access a device's simulation-owned callback data. */
    std::any& device_data(DeviceHandle handle) {
        return *_device_at(handle).data;
    }

    const std::any& device_data(DeviceHandle handle) const {
        return *_device_at(handle).data;
    }

    /** Configure this device's FIFO receive-processing queue; changes require an empty queue. */
    void set_packet_processing_config(DeviceHandle handle, PacketProcessingConfig config) {
        _validate_packet_processing_config(config);
        Device& device = _device_at(handle);
        if (device.packet_outstanding != 0)
            throw std::logic_error("cannot change packet processing config while packets are outstanding");

        device.packet_processing = config;
    }

    [[nodiscard]] PacketProcessingConfig packet_processing_config(DeviceHandle handle) const {
        return _device_at(handle).packet_processing;
    }

    /** Advance through a finite horizon, including a partial final interval. */
    void run_for(Duration duration, Duration interval) {
        AdvanceGuard guard(m_advancing);
        if (duration < Duration::zero() || interval <= Duration::zero())
            throw std::invalid_argument("run_for requires nonnegative duration and positive interval");

        if (duration > TimePoint::max() - m_now)
            throw std::invalid_argument("run_for horizon overflows simulation time");

        const TimePoint end = m_now + duration;
        if (duration == Duration::zero()) {
            _run_until(m_now);
            return;
        }

        struct MovementCleanup {
            Simulation& sim;
            ~MovementCleanup() {
                for (auto& device : sim.m_devices)
                    device.velocity = {};

                sim.m_movement_active = false;
                sim.m_pending_movement = Duration::zero();
                sim.m_force_movement_at.reset();
            }
        } cleanup{*this};
        m_movement_active = true;
        m_last_movement_time = m_now;
        m_pending_movement = Duration::zero();
        while (m_now < end) {
            _run_until(m_now);
            const Duration dt = std::min(interval, end - m_now);
            _decide_movement_velocities(dt);
            const TimePoint step_end = m_now + dt;
            m_force_movement_at = step_end;
            _run_until(step_end);
            _integrate_movement_to(m_now, true);
            m_force_movement_at.reset();
        }
    }

    /**
     * @brief Access mutable device state by handle.
     */
    template <typename State> State& state(DeviceHandle handle) {
        Device& device = _device_at(handle);
        _require_state_type<State>(device);
        return *static_cast<State*>(device.state.get());
    }

    /**
     * @brief Access mutable device state through a typed device handle.
     */
    template <typename State> State& state(TypedDeviceHandle<State> handle) {
        return state<State>(handle.raw);
    }

    /**
     * @brief Access immutable device state by handle.
     */
    template <typename State> const State& state(DeviceHandle handle) const {
        const Device& device = _device_at(handle);
        _require_state_type<State>(device);
        return *static_cast<const State*>(device.state.get());
    }

    /**
     * @brief Access immutable device state through a typed device handle.
     */
    template <typename State> const State& state(TypedDeviceHandle<State> handle) const {
        return state<State>(handle.raw);
    }

    /**
     * @brief Current simulation time.
     */
    [[nodiscard]] TimePoint now() const {
        return m_now;
    }

    /**
     * @brief Run until the event queue is empty.
     */
    void run() {
        AdvanceGuard guard(m_advancing);
        while (_next_event_time())
            _dispatch_next();
    }

    /**
     * @brief Run all scheduled work up to and including @p until.
     */
    void run_until(TimePoint until) {
        AdvanceGuard guard(m_advancing);
        _run_until(until);
    }

    /**
     * @brief Schedule a targeted event at an absolute simulation time.
     *
     * @throws std::invalid_argument if @p when is earlier than @ref now().
     */
    template <typename Event> void at(TimePoint when, DeviceHandle target, Event event) {
        _schedule(when, TraceEntry::Kind::TargetedEvent, target, std::type_index(typeid(Event)),
                  std::string(detail::type_name<Event>()),
                  [this, target, event = std::move(event)](Simulation& sim) mutable {
                      sim._record(LogEntry{
                          .kind = LogEntry::Kind::TargetedEventDispatched,
                          .time = sim.m_now,
                          .source = target,
                          .target = target,
                          .position = std::nullopt,
                          .caused_by_event_id = sim.m_current_event_id,
                      });
                      sim._dispatch_to(target, event);
                  });
    }

    /**
     * @brief Schedule a targeted event at an absolute duration since time zero.
     *
     * @throws std::invalid_argument if @p when is earlier than @ref now().
     */
    template <typename Rep, typename Period, typename Event>
    void at(std::chrono::duration<Rep, Period> when, DeviceHandle target, Event event) {
        at(TimePoint{std::chrono::duration_cast<Duration>(when)}, target, std::move(event));
    }

    /**
     * @brief Schedule a global event at an absolute simulation time.
     *
     * @throws std::invalid_argument if @p when is earlier than @ref now().
     */
    template <typename Event>
        requires(!std::invocable<Event, Simulation&>)
    void at(TimePoint when, Event event) {
        _schedule(when, TraceEntry::Kind::GlobalEvent, std::nullopt, std::type_index(typeid(Event)),
                  std::string(detail::type_name<Event>()), [this, event = std::move(event)](Simulation& sim) mutable {
                      sim._record(LogEntry{
                          .kind = LogEntry::Kind::GlobalEventDispatched,
                          .time = sim.m_now,
                          .position = std::nullopt,
                          .caused_by_event_id = sim.m_current_event_id,
                      });
                      sim._dispatch_global(event);
                  });
    }

    /**
     * @brief Schedule a global event at an absolute duration since time zero.
     *
     * @throws std::invalid_argument if @p when is earlier than @ref now().
     */
    template <typename Rep, typename Period, typename Event>
        requires(!std::invocable<Event, Simulation&>)
    void at(std::chrono::duration<Rep, Period> when, Event event) {
        at(TimePoint{std::chrono::duration_cast<Duration>(when)}, std::move(event));
    }

    /**
     * @brief Schedule an arbitrary action at an absolute simulation time.
     *
     * @throws std::invalid_argument if @p when is earlier than @ref now().
     */
    template <typename Fn>
        requires std::invocable<Fn, Simulation&>
    void at(TimePoint when, Fn&& fn) {
        using ActionType = std::decay_t<Fn>;
        _schedule(when, TraceEntry::Kind::Action, std::nullopt, std::type_index(typeid(ActionType)),
                  std::string(detail::type_name<ActionType>()),
                  [callable = std::forward<Fn>(fn)](Simulation& sim) mutable { callable(sim); });
    }

    /**
     * @brief Schedule an arbitrary action at an absolute duration since time zero.
     *
     * @throws std::invalid_argument if @p when is earlier than @ref now().
     */
    template <typename Rep, typename Period, typename Fn>
        requires std::invocable<Fn, Simulation&>
    void at(std::chrono::duration<Rep, Period> when, Fn&& fn) {
        at(TimePoint{std::chrono::duration_cast<Duration>(when)}, std::forward<Fn>(fn));
    }

    /**
     * @brief Schedule a targeted event relative to the current simulation time.
     */
    template <typename Event> void after(Duration delay, DeviceHandle target, Event event) {
        at(m_now + delay, target, std::move(event));
    }

    /**
     * @brief Schedule a global event relative to the current simulation time.
     */
    template <typename Event>
        requires(!std::invocable<Event, Simulation&>)
    void after(Duration delay, Event event) {
        at(m_now + delay, std::move(event));
    }

    /**
     * @brief Schedule an arbitrary action relative to the current simulation time.
     */
    template <typename Fn>
        requires std::invocable<Fn, Simulation&>
    void after(Duration delay, Fn&& fn) {
        at(m_now + delay, std::forward<Fn>(fn));
    }

    /**
     * @brief Set the position of a device for future radio calculations.
     */
    void set_position(DeviceHandle handle, Position position) {
        (void)_device_at(handle);
        _integrate_movement_to(m_now, true);
        _set_position(handle, position);
    }

  private:
    void _set_position(DeviceHandle handle, Position position) {
        Device& device = _device_at(handle);
        if (m_radio_backend)
            m_radio_backend->set_position(m_now, handle, position);

        device.position = position;
        device.has_position = true;
        _record(LogEntry{
            .kind = LogEntry::Kind::DeviceMoved,
            .time = m_now,
            .source = handle,
            .position = position,
            .caused_by_event_id = m_current_event_id,
        });
    }

  public:
    /**
     * @brief Read the current position of a device.
     */
    [[nodiscard]] Position position(DeviceHandle handle) const {
        return _device_at(handle).position;
    }

    /** Name of the selected radio implementation, including the default path. */
    [[nodiscard]] std::string_view radio_backend_name() const {
        return m_radio_backend ? m_radio_backend->name() : "rssi-threshold";
    }

    /**
     * @brief Chronological operational log emitted during simulation.
     */
    [[nodiscard]] const std::vector<LogEntry>& log() const {
        return m_log;
    }

    /**
     * @brief Scheduling trace for all events and actions created in the simulation.
     */
    [[nodiscard]] const std::vector<TraceEntry>& trace() const {
        return m_trace;
    }

  private:
    friend class Context;
    friend std::string visualization_json(const Simulation& sim);
    friend std::string visualization_json(const Simulation& sim, const VisualizationNamingRegistry& registry);

    struct AdvanceGuard {
        bool& advancing;
        explicit AdvanceGuard(bool& flag) : advancing(flag) {
            if (advancing)
                throw std::logic_error("nested simulation time advancement is not allowed");

            advancing = true;
        }

        ~AdvanceGuard() {
            advancing = false;
        }
    };

    static void _validate_packet_processing_config(const PacketProcessingConfig& config) {
        if (config.arrival_to_start_delay < Duration::zero() || config.service_time < Duration::zero())
            throw std::invalid_argument("packet processing delays must be nonnegative");
    }

    static TimePoint _time_after(TimePoint time, Duration delay, const char* message) {
        if (delay > TimePoint::max() - time)
            throw std::overflow_error(message);

        return time + delay;
    }

    void _record(LogEntry entry) {
        if (m_config.record == Config::Record::Ram)
            m_log.push_back(std::move(entry));
        else if (m_config.record == Config::Record::File)
            write_record(m_record_file, entry);
    }

    void _record(TraceEntry entry) {
        if (m_config.record == Config::Record::Ram)
            m_trace.push_back(std::move(entry));
        else if (m_config.record == Config::Record::File)
            write_record(m_record_file, entry);
    }

    void _log_packet(LogEntry::Kind kind, DeviceHandle target, const PacketReceived& packet) {
        _record(LogEntry{
            .kind = kind,
            .time = m_now,
            .source = packet.source,
            .target = target,
            .rssi = packet.rssi,
            .payload_size = packet.payload.size(),
            .position = std::nullopt,
            .caused_by_event_id = m_current_event_id,
        });
    }

    void _enqueue_packet(DeviceHandle target, const PacketReceived& packet) {
        _log_packet(LogEntry::Kind::PacketArrived, target, packet);
        bool overflow = false;
        bool start_now = false;
        bool schedule_start = false;
        {
            Device& device = _device_at(target);
            if (device.packet_processing.capacity && device.packet_outstanding >= *device.packet_processing.capacity) {
                overflow = true;
            } else {
                if (device.packet_outstanding == std::numeric_limits<std::size_t>::max())
                    throw std::overflow_error("packet queue outstanding count overflow");

                const TimePoint earliest_start =
                    _time_after(m_now, device.packet_processing.arrival_to_start_delay, "packet start time overflow");
                (void)_time_after(earliest_start, device.packet_processing.service_time,
                                  "packet service completion time overflow");
                device.packet_queue.push_back(QueuedPacket{packet, m_now});
                ++device.packet_outstanding;
                if (!device.packet_in_service && !device.packet_start_scheduled) {
                    start_now = device.packet_processing.arrival_to_start_delay == Duration::zero();
                    schedule_start = !start_now;
                }
            }
        }

        if (overflow)
            _log_packet(LogEntry::Kind::PacketQueueOverflow, target, packet);
        else if (start_now)
            _begin_packet_processing(target);
        else if (schedule_start)
            _schedule_packet_start(target);
    }

    void _schedule_packet_start(DeviceHandle target) {
        Device& device = _device_at(target);
        if (device.packet_start_scheduled || device.packet_in_service || device.packet_queue.empty())
            return;

        const TimePoint arrival = device.packet_queue.front().arrival;
        const TimePoint ready =
            _time_after(arrival, device.packet_processing.arrival_to_start_delay, "packet start time overflow");
        const TimePoint start = std::max(m_now, ready);
        device.packet_start_scheduled = true;
        _schedule(start, TraceEntry::Kind::Action, target, typeid(PacketProcessingStartTag),
                  std::string(detail::type_name<PacketProcessingStartTag>()), [target](Simulation& sim) {
                      sim._device_at(target).packet_start_scheduled = false;
                      sim._begin_packet_processing(target);
                  });
    }

    void _begin_packet_processing(DeviceHandle target) {
        PacketProcessingConfig processing;
        QueuedPacket queued;
        TimePoint service_end;
        {
            Device& device = _device_at(target);
            if (device.packet_in_service || device.packet_queue.empty())
                return;

            processing = device.packet_processing;
            service_end = _time_after(m_now, processing.service_time, "packet service completion time overflow");
            queued = std::move(device.packet_queue.front());
            device.packet_queue.pop_front();
            device.packet_in_service = true;
        }

        _log_packet(LogEntry::Kind::PacketProcessingStarted, target, queued.packet);
        if (processing.service_time > Duration::zero()) {
            _schedule(
                service_end, TraceEntry::Kind::Action, target, typeid(PacketProcessingCompleteTag),
                std::string(detail::type_name<PacketProcessingCompleteTag>()),
                [target, packet = queued.packet](Simulation& sim) { sim._complete_packet_processing(target, packet); });
        }

        try {
            _dispatch_handlers(target, queued.packet);
        } catch (...) {
            if (processing.service_time == Duration::zero())
                _complete_packet_processing(target, queued.packet);

            throw;
        }

        if (processing.service_time == Duration::zero())
            _complete_packet_processing(target, queued.packet);
    }

    void _complete_packet_processing(DeviceHandle target, const PacketReceived& packet) {
        Device& device = _device_at(target);
        if (!device.packet_in_service)
            return;

        device.packet_in_service = false;
        --device.packet_outstanding;
        _log_packet(LogEntry::Kind::PacketProcessingCompleted, target, packet);
        if (!device.packet_queue.empty())
            _schedule_packet_start(target);
    }

    void _run_until(TimePoint until) {
        while (true) {
            const auto next = _next_event_time();
            if (!next || *next > until)
                break;

            _dispatch_next();
        }

        m_now = std::max(m_now, until);
        if (m_movement_active)
            _integrate_movement_to(m_now, m_force_movement_at && *m_force_movement_at == m_now);
    }

    [[nodiscard]] std::optional<TimePoint> _next_event_time() const {
        auto next = m_radio_backend ? m_radio_backend->next_event_time() : std::nullopt;
        if (next && *next < m_now)
            throw std::logic_error("radio backend scheduled an event in the past");

        if (!m_queue.empty() && (!next || m_queue.top().time <= *next))
            next = m_queue.top().time;

        return next;
    }

    struct RadioBackendEvent {};

    void _dispatch_radio(TimePoint time) {
        m_now = time;
        if (m_movement_active)
            _integrate_movement_to(m_now, m_force_movement_at && *m_force_movement_at == m_now);

        const EventId id = m_next_event_id++;
        _record(TraceEntry{
            .id = id,
            .parent_id = std::nullopt,
            .time = time,
            .kind = TraceEntry::Kind::Action,
            .target = std::nullopt,
            .event_type = std::type_index(typeid(RadioBackendEvent)),
            .event_type_name = "RadioBackendEvent",
        });
        m_current_event_id = id;
        struct CurrentEventReset {
            std::optional<EventId>& current_event_id;
            ~CurrentEventReset() {
                current_event_id.reset();
            }
        } reset{m_current_event_id};
        m_radio_backend->dispatch_next();
    }

    void _dispatch_next() {
        if (m_radio_backend) {
            const auto radio_time = m_radio_backend->next_event_time();
            if (radio_time && (m_queue.empty() || *radio_time < m_queue.top().time)) {
                _dispatch_radio(*radio_time);
                return;
            }
        }

        ScheduledEvent event = std::move(const_cast<ScheduledEvent&>(m_queue.top()));
        m_queue.pop();
        m_now = event.time;
        if (m_movement_active)
            _integrate_movement_to(m_now, m_force_movement_at && *m_force_movement_at == m_now);

        m_current_event_id = event.id;
        struct CurrentEventReset {
            std::optional<EventId>& current_event_id;
            ~CurrentEventReset() {
                current_event_id.reset();
            }
        } reset{m_current_event_id};
        event.action(*this);
    }

    void _integrate_movement_to(TimePoint when, bool force) {
        if (!m_movement_active)
            return;

        if (when < m_last_movement_time)
            throw std::logic_error("movement integration time moved backwards");

        const Duration elapsed = when - m_last_movement_time;
        m_last_movement_time = when;
        if (elapsed > Duration::max() - m_pending_movement)
            throw std::overflow_error("pending movement duration overflow");

        m_pending_movement += elapsed;
        const Duration threshold = m_config.minimum_movement_update;
        if (m_pending_movement == Duration::zero() || (!force && m_pending_movement < threshold))
            return;

        const double seconds = std::chrono::duration<double>(m_pending_movement).count();
        std::vector<std::optional<Position>> updates(m_devices.size());
        for (std::size_t i = 0; i < m_devices.size(); ++i) {
            const Position velocity = m_devices[i].velocity;
            if (velocity.x == 0.0 && velocity.y == 0.0)
                continue;

            const Position position = m_devices[i].position;
            const Position next{position.x + velocity.x * seconds, position.y + velocity.y * seconds};
            if (!std::isfinite(next.x) || !std::isfinite(next.y))
                throw std::invalid_argument("movement produced non-finite position");

            updates[i] = next;
        }

        m_pending_movement = Duration::zero();
        for (std::size_t i = 0; i < updates.size(); ++i)
            if (updates[i])
                _set_position(DeviceHandle{i}, *updates[i]);
    }

    void _decide_movement_velocities(Duration dt) {
        _integrate_movement_to(m_now, true);
        const std::size_t count = m_devices.size();
        std::vector<std::shared_ptr<MovementCallback>> callbacks;
        callbacks.reserve(count);
        for (const Device& device : m_devices) {
            auto it = m_movement_callbacks.find(device.class_handle);
            callbacks.push_back(it == m_movement_callbacks.end() ? nullptr : it->second);
        }

        std::vector<Position> velocities(count);
        for (std::size_t i = 0; i < count; ++i) {
            if (!callbacks[i])
                continue;

            velocities[i] = (*callbacks[i])(*this, DeviceHandle{i}, dt, *m_devices[i].data);
            if (!std::isfinite(velocities[i].x) || !std::isfinite(velocities[i].y))
                throw std::invalid_argument("movement callback returned non-finite velocity");
        }

        for (std::size_t i = 0; i < count; ++i)
            m_devices[i].velocity = velocities[i];
    }

    template <typename State, typename... Bindings>
    DeviceHandle _add_device_instance(State initial_state, DeviceClassHandle class_handle, Bindings&&... bindings) {
        DeviceHandle handle{m_devices.size()};
        Device device;
        device.state = _make_state_storage(std::move(initial_state));
        device.state_type = std::type_index(typeid(State));
        device.state_type_name = std::string(detail::type_name<State>());
        device.class_handle = class_handle;
        device.packet_processing = m_config.packet_processing;
        (_register_binding<State>(device, std::forward<Bindings>(bindings)), ...);
        m_devices.push_back(std::move(device));
        _record(LogEntry{
            .kind = LogEntry::Kind::DeviceAdded,
            .time = m_now,
            .source = handle,
            .position = std::nullopt,
            .caused_by_event_id = std::nullopt,
        });
        return handle;
    }

    struct ErasedHandler {
        std::function<void(Context&, void*, const void*)> invoke;
    };

    struct QueuedPacket {
        PacketReceived packet;
        TimePoint arrival{};
    };
    struct PacketProcessingStartTag {};
    struct PacketProcessingCompleteTag {};

    struct Device {
        std::unique_ptr<void, void (*)(void*)> state{nullptr, +[](void*) {}};
        std::type_index state_type{typeid(void)};
        std::string state_type_name;
        DeviceClassHandle class_handle{};
        Position position{};
        bool has_position = false;
        std::unique_ptr<std::any> data = std::make_unique<std::any>();
        Position velocity{};
        PacketProcessingConfig packet_processing{};
        std::deque<QueuedPacket> packet_queue;
        std::size_t packet_outstanding = 0;
        bool packet_in_service = false;
        bool packet_start_scheduled = false;
        std::unordered_map<std::type_index, std::vector<std::shared_ptr<ErasedHandler>>> handlers;
    };

    struct ScheduledEvent {
        EventId id = 0;
        TimePoint time{};
        std::uint64_t order = 0;
        std::function<void(Simulation&)> action;
    };

    struct ScheduledEventCompare {
        auto operator()(const ScheduledEvent& lhs, const ScheduledEvent& rhs) const -> bool {
            if (lhs.time != rhs.time)
                return lhs.time > rhs.time;

            return lhs.order > rhs.order;
        }
    };

    template <typename State, typename Binding> void _register_binding(Device& device, Binding&& binding) {
        using DecayedBinding = std::decay_t<Binding>;
        using Event = typename DecayedBinding::event_type;
        auto& bucket = device.handlers[std::type_index(typeid(Event))];
        bucket.push_back(std::make_shared<ErasedHandler>(ErasedHandler{
            .invoke =
                [fn = std::forward<Binding>(binding).fn](Context& ctx, void* erased_state,
                                                         const void* erased_event) mutable {
                    static_assert(std::is_invocable_v<decltype(fn), Context&, State&, const Event&>,
                                  "Event handler must be invocable with (Context&, State&, const Event&)");
                    State& state = *static_cast<State*>(erased_state);
                    const Event& event = *static_cast<const Event*>(erased_event);
                    fn(ctx, state, event);
                },
        }));
    }

    template <typename State, typename Tuple, std::size_t... I>
    DeviceHandle _instantiate_device(State initial_state, const Tuple& bindings, DeviceClassHandle class_handle,
                                     std::index_sequence<I...>) {
        return _add_device_instance(std::move(initial_state), class_handle, std::get<I>(bindings)...);
    }

    template <typename State> static std::unique_ptr<void, void (*)(void*)> _make_state_storage(State&& state) {
        using StoredState = std::remove_cvref_t<State>;
        return {new StoredState(std::forward<State>(state)), +[](void* ptr) { delete static_cast<StoredState*>(ptr); }};
    }

    template <typename State> static void _require_state_type(const Device& device) {
        if (device.state_type != std::type_index(typeid(State)))
            throw std::bad_cast{};
    }

    void _schedule(TimePoint when, TraceEntry::Kind kind, std::optional<DeviceHandle> target,
                   std::type_index event_type, std::string event_type_name, std::function<void(Simulation&)> action) {
        if (when < m_now)
            throw std::invalid_argument("cannot schedule an event in the past");

        const EventId id = m_next_event_id++;
        _record(TraceEntry{
            .id = id,
            .parent_id = m_current_event_id,
            .time = when,
            .kind = kind,
            .target = target,
            .event_type = event_type,
            .event_type_name = std::move(event_type_name),
        });
        m_queue.push(ScheduledEvent{
            .id = id,
            .time = when,
            .order = m_next_order++,
            .action = std::move(action),
        });
    }

    template <typename Event> void _dispatch_to(DeviceHandle handle, const Event& event) {
        if constexpr (std::same_as<std::remove_cvref_t<Event>, PacketReceived>) {
            _enqueue_packet(handle, event);
        } else {
            _dispatch_handlers(handle, event);
        }
    }

    template <typename Event> void _dispatch_handlers(DeviceHandle handle, const Event& event) {
        const auto [state, handlers] = [&]() {
            Device& device = _device_at(handle);
            auto it = device.handlers.find(std::type_index(typeid(Event)));
            if (it == device.handlers.end())
                return std::pair<void*, std::vector<std::shared_ptr<ErasedHandler>>>{nullptr, {}};

            return std::pair<void*, std::vector<std::shared_ptr<ErasedHandler>>>{device.state.get(), it->second};
        }();
        if (!state)
            return;

        Context ctx(*this, handle);
        for (const auto& handler : handlers)
            handler->invoke(ctx, state, &event);
    }

    template <typename Event> void _dispatch_global(const Event& event) {
        for (std::size_t index = 0; index < m_devices.size(); ++index)
            _dispatch_to(DeviceHandle{index}, event);
    }

    void _broadcast(DeviceHandle source, std::vector<std::byte> payload) {
        const Device& sender = _device_at(source);
        _record(LogEntry{
            .kind = LogEntry::Kind::BroadcastSent,
            .time = m_now,
            .source = source,
            .payload_size = payload.size(),
            .position = std::nullopt,
            .caused_by_event_id = m_current_event_id,
        });

        if (!sender.has_position)
            return;

        if (m_radio_backend) {
            m_radio_backend->transmit(m_now, source, std::move(payload));
            return;
        }

        for (std::size_t index = 0; index < m_devices.size(); ++index) {
            DeviceHandle target{index};
            if (target == source)
                continue;

            const Device& receiver = m_devices[index];
            if (!receiver.has_position)
                continue;

            const double rssi = _compute_rssi(sender.position, receiver.position);
            if (rssi >= m_config.radio.reachability_threshold) {
                const TimePoint delivery_time = m_now + m_config.radio.delivery_delay;
                _record(LogEntry{
                    .kind = LogEntry::Kind::PacketDelivered,
                    .time = delivery_time,
                    .source = source,
                    .target = target,
                    .rssi = rssi,
                    .payload_size = payload.size(),
                    .position = std::nullopt,
                    .caused_by_event_id = m_current_event_id,
                });
                at(delivery_time, target,
                   PacketReceived{
                       .source = source,
                       .rssi = rssi,
                       .payload = payload,
                   });
            } else {
                _record(LogEntry{
                    .kind = LogEntry::Kind::PacketDropped,
                    .time = m_now,
                    .source = source,
                    .target = target,
                    .rssi = rssi,
                    .payload_size = payload.size(),
                    .position = std::nullopt,
                    .caused_by_event_id = m_current_event_id,
                });
            }
        }
    }

    [[nodiscard]] double _compute_rssi(Position lhs, Position rhs) const {
        const double dx = lhs.x - rhs.x;
        const double dy = lhs.y - rhs.y;
        const double distance = std::sqrt(dx * dx + dy * dy);
        return m_config.radio.rssi_from_distance(distance);
    }

    void _report_radio_outcome(RadioOutcome outcome) {
        (void)_device_at(outcome.source);
        (void)_device_at(outcome.target);
        _record(LogEntry{
            .kind = outcome.received ? LogEntry::Kind::PacketDelivered : LogEntry::Kind::PacketDropped,
            .time = m_now,
            .source = outcome.source,
            .target = outcome.target,
            .rssi = outcome.rssi,
            .payload_size = outcome.payload.size(),
            .position = std::nullopt,
            .caused_by_event_id = m_current_event_id,
        });
        if (outcome.received)
            at(m_now, outcome.target,
               PacketReceived{
                   .source = outcome.source,
                   .rssi = outcome.rssi,
                   .payload = std::move(outcome.payload),
               });
    }

    Device& _device_at(DeviceHandle handle) {
        if (handle.value >= m_devices.size())
            throw std::out_of_range("invalid device handle");

        return m_devices[handle.value];
    }

    const Device& _device_at(DeviceHandle handle) const {
        if (handle.value >= m_devices.size())
            throw std::out_of_range("invalid device handle");

        return m_devices[handle.value];
    }

    Config m_config;
    std::mt19937_64 m_random;
    TimePoint m_now{};
    std::vector<Device> m_devices;
    std::priority_queue<ScheduledEvent, std::vector<ScheduledEvent>, ScheduledEventCompare> m_queue;
    std::uint64_t m_next_order = 0;
    EventId m_next_event_id = 1;
    std::optional<EventId> m_current_event_id;
    std::vector<LogEntry> m_log;
    std::vector<TraceEntry> m_trace;
    std::ofstream m_record_file; ///< Open with `Record::File` only.
    bool m_advancing = false;
    bool m_movement_active = false;
    TimePoint m_last_movement_time{};
    Duration m_pending_movement{};
    std::optional<TimePoint> m_force_movement_at;
    std::map<DeviceClassHandle, std::shared_ptr<MovementCallback>> m_movement_callbacks;
    // Destroy the backend before queues and state used by its report callback.
    std::unique_ptr<RadioBackend> m_radio_backend;
};

inline Context::TimePoint Context::now() const {
    return m_sim.now();
}

inline void Context::broadcast(std::vector<std::byte> payload) {
    m_sim._broadcast(m_current, std::move(payload));
}

inline void Context::move_to(Position position) {
    m_sim.set_position(m_current, position);
}

inline Position Context::position(DeviceHandle handle) const {
    return m_sim.position(handle);
}

template <typename Event> inline void Context::at(TimePoint when, DeviceHandle target, Event event) {
    m_sim.at(when, target, std::move(event));
}

template <typename Rep, typename Period, typename Event>
inline void Context::at(std::chrono::duration<Rep, Period> when, DeviceHandle target, Event event) {
    m_sim.at(when, target, std::move(event));
}

template <typename Event> inline void Context::at(TimePoint when, Event event) {
    m_sim.at(when, std::move(event));
}

template <typename Rep, typename Period, typename Event>
inline void Context::at(std::chrono::duration<Rep, Period> when, Event event) {
    m_sim.at(when, std::move(event));
}

template <typename Event> inline void Context::after(Duration delay, DeviceHandle target, Event event) {
    m_sim.after(delay, target, std::move(event));
}

template <typename Event> inline void Context::after(Duration delay, Event event) {
    m_sim.after(delay, std::move(event));
}

} // namespace bricks::schwi

namespace bricks::schwi {

namespace detail {

template <typename T> constexpr std::string_view type_name() {
#if defined(__clang__) || defined(__GNUC__)
    constexpr std::string_view signature = __PRETTY_FUNCTION__;
    constexpr std::string_view key = "T = ";
    const std::size_t start = signature.find(key);
    if (start == std::string_view::npos)
        return signature;

    const std::size_t value_start = start + key.size();
    const std::size_t value_end = signature.find_first_of(";]", value_start);
    return signature.substr(value_start, value_end - value_start);
#elif defined(_MSC_VER)
    constexpr std::string_view signature = __FUNCSIG__;
    constexpr std::string_view key = "type_name<";
    const std::size_t start = signature.find(key);
    if (start == std::string_view::npos)
        return signature;

    const std::size_t value_start = start + key.size();
    const std::size_t value_end = signature.find(">(void)", value_start);
    return signature.substr(value_start, value_end - value_start);
#else
    return "unknown";
#endif
}

} // namespace detail

} // namespace bricks::schwi
