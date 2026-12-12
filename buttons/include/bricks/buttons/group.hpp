#pragma once

#include "bricks/buttons/events.hpp"
#include "bricks/events/concepts.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <variant>
#include <vector>

namespace bricks::buttons {

/**
 * @brief Gestures of `N` buttons: presses, clicks, double clicks and holds of each, and chords, clicks of several
 * together (docs/gestures.md).
 *
 * Hardware-free: each `tick` is told the time and whether each button is held, and sends the events since the last to a
 * receiver of `Events` (`bricks::events::AcceptsEvents`), so tests drive it with any timeline. `GpioGroup` (`idf.hpp`)
 * reads the pins for it, and `LoopSender` posts its events to an ESP-IDF event loop.
 */
template <std::size_t N>
class Group {
    static_assert(N >= 1 && N <= max_buttons);

  public:
    /// A level must stay this long before it counts, so that a contact's bounce makes no press.
    static constexpr Ms debounce_ms = 20;
    /// Held longer than this, a press is a hold.
    static constexpr Ms hold_ms = 500;
    /// A release not followed by another press within this is a click; else the second press makes a double click.
    static constexpr Ms click_ms = 200;
    /// A click, or a chord short of every button, waits this long after its last release for more buttons' clicks.
    static constexpr Ms both_wait_ms = 300;
    /// Clicks overlapping, or this close, are one chord.
    static constexpr Ms both_gap_ms = 50;

    /// `Gesture::_button` of a chord.
    static constexpr std::size_t chord = N;
    /// Every button, as a chord's `_buttons`.
    static constexpr Mask all = static_cast<Mask>((std::uint32_t{1} << N) - 1);

    /// @param held Whether each button is held now: a button held from the start makes no press until it is let go.
    /// @param id Every event's `_group`.
    Group(std::array<bool, N> held, Ms now, std::uint8_t id = 0) : m_id(id) {
        for (std::size_t i = 0; i < N; ++i)
            m_buttons[i] = {._level = held[i], ._raw = held[i], ._raw_since = now};
    }

    /// Every pass of the main loop, some 10 to 20 ms apart: sends the events since the last, button by button, then the
    /// chords.
    template <bricks::events::AcceptsEvents<Events> Receiver>
    void tick(Ms now, std::array<bool, N> held, Receiver& receiver) {
        std::array<std::deque<Single>, N> fresh;

        for (std::size_t i = 0; i < N; ++i)
            step(m_buttons[i], i, now, debounce(m_buttons[i], now, held[i]), fresh[i]);

        const auto snapshot = status();

        for (std::size_t i = 0; i < N; ++i) {
            for (auto& event : fresh[i]) {
                std::visit([&](auto& each) { each._status = snapshot; }, event);
                m_waiting[i].push_back({._event = event});
            }
        }

        settle_clicks(now, snapshot);

        // Everything but a click goes at once; a click once no chord can take it any more.
        for (std::size_t i = 0; i < N; ++i) {
            for (auto it = m_waiting[i].begin(); it != m_waiting[i].end();) {
                if (it->_fate == Fate::Wait) {
                    ++it;
                    continue;
                }

                if (it->_fate == Fate::Send)
                    std::visit([&](const auto& each) { receiver.send(each); }, it->_event);

                it = m_waiting[i].erase(it);
            }
        }

        for (const auto& chord : m_chords)
            receiver.send(chord);

        m_chords.clear();
    }

    Statuses status() const {
        Statuses statuses(N);

        for (std::size_t i = 0; i < N; ++i)
            statuses.set(i, status(m_buttons[i]));

        return statuses;
    }

    /// Whether each button is held, after debouncing, also one held since the start.
    std::array<bool, N> held() const {
        std::array<bool, N> levels{};

        for (std::size_t i = 0; i < N; ++i)
            levels[i] = m_buttons[i]._level;

        return levels;
    }

  private:
    enum class Phase : std::uint8_t { Released, Pressed, Holding, ClickedWaiting, ClickedPress };

    enum class Edge : std::int8_t { Released = -1, None = 0, Pressed = 1 };

    /// What a tick does with an event not yet sent: a click may wait for a chord, or be merged into one.
    enum class Fate : std::uint8_t { Send, Wait, Merged };

    using Single = std::variant<Pressed, Released, Clicked, DoubleClicked, HoldStarted, HoldEnded>;

    struct Button {
        bool _level = false; ///< Debounced.
        bool _raw = false;
        Ms _raw_since = 0;
        Phase _phase = Phase::Released;
        Ms _start = 0; ///< Of the first press.
        Ms _end = 0;   ///< Of the first release, waiting for a click or a double click.
    };

    struct Waiting {
        Single _event;
        Fate _fate = Fate::Send;
    };

    /// A click waiting in `m_waiting`, for `settle_clicks`.
    struct Candidate {
        std::size_t _button = 0;
        Waiting* _waiting = nullptr;
        Ms _start = 0;
        Ms _time = 0;
    };

    /// Clicks that overlap, or nearly, one of each of `_buttons`.
    struct Cluster {
        Mask _buttons = 0;
        Ms _start = 0;
        Ms _time = 0;     ///< Of the last release.
        std::size_t _first = 0; ///< In `m_candidates`, with the next `_size`.
        std::size_t _size = 0;
    };

    std::uint8_t m_id;
    std::array<Button, N> m_buttons;
    std::array<std::deque<Waiting>, N> m_waiting; ///< Events not yet sent: clicks waiting for a chord.
    std::vector<Candidate> m_candidates;          ///< Kept between ticks so as not to allocate each one.
    std::vector<ChordClicked> m_chords;

    static Edge debounce(Button& button, Ms now, bool held) {
        if (held != button._raw) {
            button._raw = held;
            button._raw_since = now;
        }

        if (button._raw == button._level || now - button._raw_since < debounce_ms)
            return Edge::None;

        button._level = button._raw;
        return button._level ? Edge::Pressed : Edge::Released;
    }

    template <typename Event>
    Event make(std::size_t index, Ms start, Ms time) const {
        Event event;
        event._group = m_id;
        event._button = index;
        event._start = start;
        event._time = time;
        return event;
    }

    /// The button's state machine, one edge (or none) at a time.
    void step(Button& button, std::size_t index, Ms now, Edge edge, std::deque<Single>& out) const {
        switch (button._phase) {
        case Phase::Released:
            if (edge == Edge::Pressed) {
                button._phase = Phase::Pressed;
                button._start = now;
                out.push_back(make<Pressed>(index, now, now));
            }

            return;

        case Phase::Pressed:
            if (edge == Edge::Released) {
                button._phase = Phase::ClickedWaiting;
                button._end = now;
                out.push_back(make<Released>(index, button._start, now));
            } else if (now - button._start > hold_ms) {
                button._phase = Phase::Holding;
                out.push_back(make<HoldStarted>(index, button._start, now));
            }

            return;

        case Phase::Holding:
            if (edge == Edge::Released) {
                button._phase = Phase::Released;
                out.push_back(make<Released>(index, button._start, now));
                out.push_back(make<HoldEnded>(index, button._start, now));
            }

            return;

        case Phase::ClickedWaiting:
            if (edge == Edge::Pressed) {
                button._phase = Phase::ClickedPress;
                out.push_back(make<Pressed>(index, button._start, now));
            } else if (now - button._end > click_ms) {
                button._phase = Phase::Released;
                out.push_back(make<Clicked>(index, button._start, button._end));
            }

            return;

        case Phase::ClickedPress:
            if (edge == Edge::Released) {
                button._phase = Phase::Released;
                out.push_back(make<Released>(index, button._start, now));
                out.push_back(make<DoubleClicked>(index, button._start, now));
            }

            return;
        }
    }

    static Status status(const Button& button) {
        switch (button._phase) {
        case Phase::Pressed:
        case Phase::ClickedPress:
            return Status::Pressed;
        case Phase::Holding:
            return Status::Holding;
        default:
            return Status::Released;
        }
    }

    /// Decides each waiting click's fate. Clicks of different buttons that overlap, or come within `both_gap_ms`, are a
    /// cluster, taken in the order of their presses. A cluster of every button is complete; any other waits until
    /// `both_wait_ms` after its last release for more. Then a cluster of one click is that click, and one of more is a
    /// chord in place of its clicks.
    void settle_clicks(Ms now, Statuses snapshot) {
        m_candidates.clear();

        for (std::size_t i = 0; i < N; ++i) {
            for (auto& waiting : m_waiting[i]) {
                if (const auto* click = std::get_if<Clicked>(&waiting._event))
                    m_candidates.push_back({._button = i, ._waiting = &waiting, ._start = click->_start,
                                            ._time = click->_time});
            }
        }

        std::stable_sort(m_candidates.begin(), m_candidates.end(),
                         [](const Candidate& a, const Candidate& b) { return a._start < b._start; });

        Cluster cluster;

        for (std::size_t i = 0; i < m_candidates.size(); ++i) {
            const auto& candidate = m_candidates[i];
            const auto bit = static_cast<Mask>(1U << candidate._button);

            if (cluster._size > 0 && !(cluster._buttons & bit) && candidate._start <= cluster._time + both_gap_ms) {
                cluster._buttons |= bit;
                cluster._time = std::max(cluster._time, candidate._time);
                ++cluster._size;
                continue;
            }

            if (cluster._size > 0)
                settle(cluster, now, snapshot);

            cluster = {._buttons = bit, ._start = candidate._start, ._time = candidate._time, ._first = i, ._size = 1};
        }

        if (cluster._size > 0)
            settle(cluster, now, snapshot);
    }

    void settle(const Cluster& cluster, Ms now, Statuses snapshot) {
        const bool ready = cluster._buttons == all || now - cluster._time > both_wait_ms;
        const auto fate = !ready ? Fate::Wait : cluster._size == 1 ? Fate::Send : Fate::Merged;

        for (std::size_t i = cluster._first; i < cluster._first + cluster._size; ++i)
            m_candidates[i]._waiting->_fate = fate;

        if (fate != Fate::Merged)
            return;

        auto clicked = make<ChordClicked>(chord, cluster._start, cluster._time);
        clicked._status = snapshot;
        clicked._buttons = cluster._buttons;
        m_chords.push_back(clicked);
    }
};

/// Two buttons, whose chord is a click of both.
using Pair = Group<2>;

} // namespace bricks::buttons
