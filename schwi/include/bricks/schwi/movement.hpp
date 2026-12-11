#pragma once

#include "core.hpp"
#include <span>

namespace bricks::schwi {

/** Inclusive bounds, in seconds for dwell times and position units/second for speed. */
struct MovementRange {
    double min = 0.0;
    double max = 0.0;
};

struct ObjectiveTransition {
    std::size_t target = 0;
    double weight = 1.0;
};

/** An empty or all-zero transition list makes an objective a terminal destination. */
struct MovementObjective {
    Position position{};
    MovementRange dwell_seconds{};
    std::vector<ObjectiveTransition> transitions;
};

/**
 * Called after dwelling, before each departure. Read device/game state through sim.
 * Return relative destination weights; an empty/all-zero result waits and retries
 * at the next update. The supplied edges are the current objective's defaults.
 */
using MovementStrategy = std::function<std::vector<ObjectiveTransition>(
    const Simulation& sim, DeviceHandle player, std::size_t objective,
    std::span<const ObjectiveTransition> defaults)>;

struct ObjectiveMovement {
    std::vector<MovementObjective> objectives;
    std::size_t initial_objective = 0;
    MovementRange speed{1.0, 1.0};
    Simulation::Duration update_interval = std::chrono::milliseconds{100};
    MovementStrategy strategy{};
};

/** Delivered on arrival, including placement at the initial objective. */
struct ObjectiveReached {
    std::size_t objective = 0;
};

/** What a movement is doing, and what its handle asks of it. */
struct MovementStatus {
    std::size_t objective = 0; ///< Where it is, or walks to.
    bool travelling = false;
    bool paused = false;
    bool stopped = false;
};

/** Explicit cancellation; destroying the handle does not stop movement. */
class MovementHandle {
public:
    explicit MovementHandle(std::shared_ptr<MovementStatus> status) : m_status(std::move(status)) {}
    void stop() const { m_status->stopped = true; }
    /** Stands still, so that someone else may move the device; `resume` goes on from where it is then. */
    void pause() const { m_status->paused = true; }
    void resume() const { m_status->paused = false; }
    const MovementStatus& status() const { return *m_status; }
private:
    std::shared_ptr<MovementStatus> m_status;
};

namespace detail {
inline void validate_movement_range(MovementRange range, bool positive) {
    if (!std::isfinite(range.min) || !std::isfinite(range.max) || range.min < 0.0 ||
        range.max < range.min || (positive && range.min == 0.0))
        throw std::invalid_argument("invalid movement range");
}

inline double validate_transitions(std::span<const ObjectiveTransition> transitions, std::size_t count) {
    double total = 0.0;
    for (const auto& transition : transitions) {
        if (transition.target >= count || !std::isfinite(transition.weight) || transition.weight < 0.0)
            throw std::invalid_argument("invalid objective transition");
        total += transition.weight;
    }
    if (!std::isfinite(total))
        throw std::invalid_argument("objective weights overflow");
    return total;
}

struct ObjectiveWalker : std::enable_shared_from_this<ObjectiveWalker> {
    ObjectiveMovement model;
    DeviceHandle device;
    Simulation::TimePoint end;
    std::mt19937_64 random;
    std::shared_ptr<MovementStatus> status;
    std::size_t& objective = status->objective;
    bool& travelling = status->travelling;
    double dwell = 0.0;
    double speed = 0.0;

    explicit ObjectiveWalker(std::shared_ptr<MovementStatus> shared) : status(std::move(shared)) {}

    // Use explicit conversion instead of implementation-dependent standard distributions.
    double unit() { return static_cast<double>(random() >> 11) * 0x1.0p-53; }
    double sample(MovementRange range) { return std::lerp(range.min, range.max, unit()); }

    void arrive(Simulation& sim) {
        travelling = false;
        dwell = sample(model.objectives[objective].dwell_seconds);
        sim.after(Simulation::Duration::zero(), device, ObjectiveReached{objective});
    }

    void schedule(Simulation& sim) {
        if (status->stopped || sim.now() >= end)
            return;
        const auto delay = std::min(model.update_interval, end - sim.now());
        sim.after(delay, [self = shared_from_this(), delay](Simulation& current) {
            self->tick(current, std::chrono::duration<double>(delay).count());
        });
    }

    void tick(Simulation& sim, double seconds) {
        if (status->stopped)
            return;
        if (status->paused) {
            schedule(sim);
            return;
        }
        if (!travelling) {
            if (dwell >= seconds) {
                dwell -= seconds;
                schedule(sim);
                return;
            }
            seconds -= dwell;
            dwell = 0.0;
            const auto& defaults = model.objectives[objective].transitions;
            const auto choices = model.strategy
                ? model.strategy(sim, device, objective, defaults)
                : std::vector<ObjectiveTransition>{};
            const std::span<const ObjectiveTransition> transitions = model.strategy
                ? std::span<const ObjectiveTransition>{choices}
                : std::span<const ObjectiveTransition>{defaults};
            const double total = validate_transitions(transitions, model.objectives.size());
            if (total == 0.0) {
                if (model.strategy)
                    schedule(sim);
                return;
            }
            double choice = unit() * total;
            for (const auto& transition : transitions) {
                if (transition.weight == 0.0)
                    continue;
                objective = transition.target;
                if (choice < transition.weight)
                    break;
                choice -= transition.weight;
            }
            speed = sample(model.speed);
            travelling = true;
        }
        const auto from = sim.position(device);
        const auto to = model.objectives[objective].position;
        const double distance = std::hypot(to.x - from.x, to.y - from.y);
        const double step = speed * seconds;
        if (distance <= step) {
            sim.set_position(device, to);
            arrive(sim);
        } else {
            const double fraction = step / distance;
            sim.set_position(device, {std::lerp(from.x, to.x, fraction), std::lerp(from.y, to.y, fraction)});
        }
        schedule(sim);
    }
};
} // namespace detail

/**
 * Start at the initial objective now and move for a finite duration.
 * Each leg samples a weighted destination and speed, then moves in straight steps.
 * Arrivals/dwell completion are quantized to update_interval; positions remain fixed
 * between updates. Use one active movement per device; stop it before replacing it.
 */
inline MovementHandle start_objective_movement(Simulation& sim, DeviceHandle device,
                                               ObjectiveMovement model, Simulation::Duration duration) {
    (void)sim.position(device); // Validate before scheduling or consuming randomness.
    if (model.objectives.empty() || model.initial_objective >= model.objectives.size() ||
        model.update_interval <= Simulation::Duration::zero() || duration <= Simulation::Duration::zero() ||
        sim.now().time_since_epoch() > Simulation::Duration::max() - duration)
        throw std::invalid_argument("invalid objective movement configuration");
    detail::validate_movement_range(model.speed, true);
    for (const auto& objective : model.objectives) {
        detail::validate_movement_range(objective.dwell_seconds, false);
        if (!std::isfinite(objective.position.x) || !std::isfinite(objective.position.y))
            throw std::invalid_argument("invalid objective position");
        detail::validate_transitions(objective.transitions, model.objectives.size());
        for (const auto& other : model.objectives)
            if (!std::isfinite(std::hypot(other.position.x - objective.position.x, other.position.y - objective.position.y)))
                throw std::invalid_argument("objective distance overflow");
    }
    auto walker = std::make_shared<detail::ObjectiveWalker>(std::make_shared<MovementStatus>());
    walker->model = std::move(model);
    walker->device = device;
    walker->end = sim.now() + duration;
    walker->random = sim.make_random_engine();
    walker->objective = walker->model.initial_objective;
    sim.set_position(device, walker->model.objectives[walker->objective].position);
    walker->arrive(sim);
    walker->schedule(sim);
    return MovementHandle{walker->status};
}

} // namespace bricks::schwi
