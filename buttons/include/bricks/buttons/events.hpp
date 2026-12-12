#pragma once

#include "bricks/utility/typelist.hpp"

#include <cstddef>
#include <cstdint>
#include <string_view>
#include <type_traits>

/**
 * The events of a group of buttons (docs/gestures.md), as bricks events: each names itself (`bricks::events::NamedEvent`),
 * is trivially copyable and of one size for groups of any size, for an ESP-IDF event loop (`idf.hpp`), and is sent to any
 * receiver of `Events` (`bricks::events::AcceptsEvents`).
 */
namespace bricks::buttons {

using Ms = std::uint64_t;

/// The most buttons a group may have: as many as `Statuses` and a chord's `Mask` hold.
inline constexpr std::size_t max_buttons = 16;

/// A set of a group's buttons, bit `i` for button `i`.
using Mask = std::uint16_t;

enum class Status : std::uint8_t { Released, Pressed, Holding };

/// The status of each button of a group, as an event is told: two bits a button, so that every event has one size.
class Statuses {
  public:
    constexpr Statuses() = default;

    explicit constexpr Statuses(std::size_t size) : m_size(static_cast<std::uint8_t>(size)) {}

    constexpr Status operator[](std::size_t button) const {
        return static_cast<Status>((m_bits >> (2 * button)) & 3U);
    }

    constexpr void set(std::size_t button, Status status) {
        m_bits &= ~(std::uint32_t{3} << (2 * button));
        m_bits |= std::uint32_t{static_cast<std::uint8_t>(status)} << (2 * button);
    }

    /// The group's number of buttons.
    constexpr std::size_t size() const {
        return m_size;
    }

    constexpr bool operator==(const Statuses&) const = default;

  private:
    std::uint32_t m_bits = 0;
    std::uint8_t m_size = 0;
};

static_assert(2 * max_buttons <= 32 && max_buttons <= 8 * sizeof(Mask));

/// What every event of a button says.
struct Gesture {
    std::uint8_t _group = 0; ///< The group's id, as it was made: tells apart groups that post to one loop.
    std::size_t _button = 0; ///< In the order the group was given its buttons; for a chord, `Group::chord`.
    Ms _start = 0;           ///< When the gesture began: its first press.
    Ms _time = 0;            ///< When it happened; a click's is its release.
    Statuses _status{};

    bool operator==(const Gesture&) const = default;
};

struct Pressed : Gesture {
    static constexpr std::string_view name = "pressed";
};

struct Released : Gesture {
    static constexpr std::string_view name = "released";
};

/// A press and its release, not followed by another press within `Group::click_ms`.
struct Clicked : Gesture {
    static constexpr std::string_view name = "clicked";
};

/// A click and a second press, at its release.
struct DoubleClicked : Gesture {
    static constexpr std::string_view name = "double_clicked";
};

/// A press held longer than `Group::hold_ms`.
struct HoldStarted : Gesture {
    static constexpr std::string_view name = "hold_started";
};

/// The release of a hold.
struct HoldEnded : Gesture {
    static constexpr std::string_view name = "hold_ended";
};

/// Clicks of two or more buttons together, in place of theirs: `_button` is `Group::chord`, `_buttons` says which.
struct ChordClicked : Gesture {
    static constexpr std::string_view name = "chord_clicked";

    Mask _buttons = 0;

    bool operator==(const ChordClicked&) const = default;
};

using Events = bricks::utility::type_list::type<Pressed, Released, Clicked, DoubleClicked, HoldStarted, HoldEnded,
                                                ChordClicked>;

static_assert(std::is_trivially_copyable_v<Gesture> && std::is_trivially_copyable_v<ChordClicked>);

} // namespace bricks::buttons
