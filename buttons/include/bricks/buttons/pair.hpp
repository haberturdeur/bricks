#pragma once

#include "bricks/buttons/events.hpp"
#include "bricks/events/concepts.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <variant>

namespace bricks::buttons {

/**
 * @brief Gestures of two buttons: presses, clicks, double clicks and holds of each, and a click of both together
 * (docs/gestures.md).
 *
 * Hardware-free: each `tick` is told the time and whether each button is held, and sends the events since the last to a
 * receiver of `Events` (`bricks::events::AcceptsEvents`), so tests drive it with any timeline. `GpioPair` (`idf.hpp`)
 * reads two pins for it, and `LoopSender` posts its events to an ESP-IDF event loop.
 */
class Pair {
  public:
    /// A level must stay this long before it counts, so that a contact's bounce makes no press.
    static constexpr Ms debounce_ms = 20;
    /// Held longer than this, a press is a hold.
    static constexpr Ms hold_ms = 500;
    /// A release not followed by another press within this is a click; else the second press makes a double click.
    static constexpr Ms click_ms = 200;
    /// A click waits this long after its release for the other button's, to become a click of both.
    static constexpr Ms both_wait_ms = 300;
    /// Two clicks overlapping, or this close, are a click of both.
    static constexpr Ms both_gap_ms = 50;

    /// `Gesture::_button` of a click of both.
    static constexpr std::size_t both = 2;

    /// @param held Whether each button is held now: a button held from the start makes no press until it is let go.
    Pair(std::array<bool, 2> held, Ms now) {
        for (std::size_t i = 0; i < 2; ++i)
            m_buttons[i] = {._level = held[i], ._raw = held[i], ._raw_since = now};
    }

    /// Every pass of the main loop, some 10 to 20 ms apart: sends the events since the last, of the first button, then of
    /// the second, then of both.
    template <bricks::events::AcceptsEvents<Events> Receiver>
    void tick(Ms now, std::array<bool, 2> held, Receiver& receiver) {
        std::array<std::deque<Single>, 2> fresh;

        for (std::size_t i = 0; i < 2; ++i)
            step(m_buttons[i], i, now, debounce(m_buttons[i], now, held[i]), fresh[i]);

        const auto snapshot = status();

        for (std::size_t i = 0; i < 2; ++i) {
            for (auto& event : fresh[i]) {
                std::visit([&](auto& each) { each._status = snapshot; }, event);
                m_waiting[i].push_back(event);
            }

            // Everything but a click goes at once; a click once it waited for the other button's.
            for (auto it = m_waiting[i].begin(); it != m_waiting[i].end();) {
                const auto* click = std::get_if<Clicked>(&*it);

                if (click && now - click->_time <= both_wait_ms) {
                    ++it;
                    continue;
                }

                std::visit([&](const auto& each) { receiver.send(each); }, *it);
                it = m_waiting[i].erase(it);
            }
        }

        pair_clicks(snapshot, receiver);
    }

    Statuses status() const {
        return {status(m_buttons[0]), status(m_buttons[1])};
    }

    /// Whether each button is held, after debouncing, also one held since the start.
    std::array<bool, 2> held() const {
        return {m_buttons[0]._level, m_buttons[1]._level};
    }

  private:
    enum class Phase : std::uint8_t { Released, Pressed, Holding, ClickedWaiting, ClickedPress };

    enum class Edge : std::int8_t { Released = -1, None = 0, Pressed = 1 };

    using Single = std::variant<Pressed, Released, Clicked, DoubleClicked, HoldStarted, HoldEnded>;

    struct Button {
        bool _level = false; ///< Debounced.
        bool _raw = false;
        Ms _raw_since = 0;
        Phase _phase = Phase::Released;
        Ms _start = 0; ///< Of the first press.
        Ms _end = 0;   ///< Of the first release, waiting for a click or a double click.
    };

    std::array<Button, 2> m_buttons;
    std::array<std::deque<Single>, 2> m_waiting; ///< Events not yet sent: clicks waiting for the other button's.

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
    static Event make(std::size_t index, Ms start, Ms time) {
        Event event;
        event._button = index;
        event._start = start;
        event._time = time;
        return event;
    }

    /// The button's state machine, one edge (or none) at a time.
    static void step(Button& button, std::size_t index, Ms now, Edge edge, std::deque<Single>& out) {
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

    /// Clicks of the two buttons that overlap, or nearly, become one click of both, in place of theirs.
    template <typename Receiver>
    void pair_clicks(Statuses snapshot, Receiver& receiver) {
        auto first = m_waiting[0].begin();
        auto second = m_waiting[1].begin();

        while (first != m_waiting[0].end() && second != m_waiting[1].end()) {
            const auto* one = std::get_if<Clicked>(&*first);
            const auto* other = std::get_if<Clicked>(&*second);

            if (!one) {
                ++first;
                continue;
            }

            if (!other) {
                ++second;
                continue;
            }

            if (one->_start > other->_time + both_gap_ms || other->_start > one->_time + both_gap_ms) {
                if (one->_time < other->_time)
                    ++first;
                else
                    ++second;

                continue;
            }

            auto clicked = make<BothClicked>(both, std::min(one->_start, other->_start), std::max(one->_time, other->_time));
            clicked._status = snapshot;
            receiver.send(clicked);
            first = m_waiting[0].erase(first);
            second = m_waiting[1].erase(second);
        }
    }
};

} // namespace bricks::buttons
