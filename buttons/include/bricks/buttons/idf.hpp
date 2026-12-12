#pragma once

#include "bricks/buttons/group.hpp"
#include "bricks/events.hpp"

#include <driver/gpio.h>
#include <esp_event_base.h>

#include <array>
#include <concepts>
#include <cstddef>

ESP_EVENT_DECLARE_BASE(BRICKS_BUTTONS_EVENT);

/**
 * The board's side of a `Group` (docs/gestures.md): its pins, and its events on an ESP-IDF event loop.
 */
namespace bricks::buttons {

/// The buttons' events as an `events::Base`, to post to and handle on an `events::EventLoop`: one for groups of any size,
/// whose events tell their group by `_group`.
using EventBase = bricks::events::Base<BRICKS_BUTTONS_EVENT, Pressed, Released, Clicked, DoubleClicked, HoldStarted,
                                       HoldEnded, ChordClicked>;

/// `N` buttons that connect their pins to ground when pressed, with the pins' own pull-ups.
template <std::size_t N>
class GpioGroup {
  public:
    explicit GpioGroup(std::array<gpio_num_t, N> pins) : m_pins(pins) {
        gpio_config_t input{};

        for (const auto pin : m_pins)
            input.pin_bit_mask |= 1ULL << pin;

        input.mode = GPIO_MODE_INPUT;
        input.pull_up_en = GPIO_PULLUP_ENABLE;
        ESP_ERROR_CHECK(gpio_config(&input));
    }

    template <typename... Pins>
        requires(sizeof...(Pins) == N && (std::same_as<Pins, gpio_num_t> && ...))
    explicit GpioGroup(Pins... pins) : GpioGroup(std::array<gpio_num_t, N>{pins...}) {}

    /// Whether each is held now, not debounced: what `Group::tick` takes.
    std::array<bool, N> held() const {
        std::array<bool, N> levels{};

        for (std::size_t i = 0; i < N; ++i)
            levels[i] = gpio_get_level(m_pins[i]) == 0;

        return levels;
    }

  private:
    std::array<gpio_num_t, N> m_pins;
};

using GpioPair = GpioGroup<2>;

/// A receiver of a `Group`'s events that posts each to `Loop`, an `events::EventLoop` or `EventLoopManaged` of
/// `EventBase`: its handlers then run on the loop's task, or, for a basic loop without one, in its owner's `run`.
template <typename Loop>
class LoopSender {
  public:
    /// @param wait How long a post may wait for room in the loop's queue: 0 for a loop that only the same task runs,
    /// which would otherwise wait for itself; a full queue then throws.
    explicit LoopSender(Loop& loop, TickType_t wait = portMAX_DELAY) : m_loop(loop), m_wait(wait) {}

    template <typename Event>
    void send(const Event& event) {
        m_loop.post(event, m_wait);
    }

  private:
    Loop& m_loop;
    TickType_t m_wait;
};

} // namespace bricks::buttons
