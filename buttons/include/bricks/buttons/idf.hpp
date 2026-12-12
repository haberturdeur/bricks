#pragma once

#include "bricks/buttons/pair.hpp"
#include "bricks/events.hpp"

#include <driver/gpio.h>
#include <esp_event_base.h>

#include <array>

ESP_EVENT_DECLARE_BASE(BRICKS_BUTTONS_EVENT);

/**
 * The board's side of a `Pair` (docs/gestures.md): its two pins, and its events on an ESP-IDF event loop.
 */
namespace bricks::buttons {

/// The buttons' events as an `events::Base`, to post to and handle on an `events::EventLoop`.
using EventBase = bricks::events::Base<BRICKS_BUTTONS_EVENT, Pressed, Released, Clicked, DoubleClicked, HoldStarted,
                                       HoldEnded, BothClicked>;

/// Two buttons that connect their pins to ground when pressed, with the pins' own pull-ups.
class GpioPair {
  public:
    GpioPair(gpio_num_t first, gpio_num_t second) : m_pins{first, second} {
        gpio_config_t input{};
        input.pin_bit_mask = (1ULL << first) | (1ULL << second);
        input.mode = GPIO_MODE_INPUT;
        input.pull_up_en = GPIO_PULLUP_ENABLE;
        ESP_ERROR_CHECK(gpio_config(&input));
    }

    /// Whether each is held now, not debounced: what `Pair::tick` takes.
    std::array<bool, 2> held() const {
        return {gpio_get_level(m_pins[0]) == 0, gpio_get_level(m_pins[1]) == 0};
    }

  private:
    std::array<gpio_num_t, 2> m_pins;
};

/// A receiver of a `Pair`'s events that posts each to `Loop`, an `events::EventLoop` or `EventLoopManaged` of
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
