#pragma once

#include "bricks/utility/typelist.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>

/**
 * The events of two buttons (docs/gestures.md), as bricks events: each names itself (`bricks::events::NamedEvent`), is
 * trivially copyable for an ESP-IDF event loop (`idf.hpp`), and is sent to any receiver of `Events`
 * (`bricks::events::AcceptsEvents`).
 */
namespace bricks::buttons {

using Ms = std::uint64_t;

enum class Status : std::uint8_t { Released, Pressed, Holding };

/// Of both buttons, as the event is told.
using Statuses = std::array<Status, 2>;

/// What every event of a button says.
struct Gesture {
    std::size_t _button = 0; ///< 0 or 1, in the order the pair was given its buttons.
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

/// A press and its release, not followed by another press within `Pair::click_ms`.
struct Clicked : Gesture {
    static constexpr std::string_view name = "clicked";
};

/// A click and a second press, at its release.
struct DoubleClicked : Gesture {
    static constexpr std::string_view name = "double_clicked";
};

/// A press held longer than `Pair::hold_ms`.
struct HoldStarted : Gesture {
    static constexpr std::string_view name = "hold_started";
};

/// The release of a hold.
struct HoldEnded : Gesture {
    static constexpr std::string_view name = "hold_ended";
};

/// Clicks of both buttons at once, in place of the two: `_button` is `Pair::both`.
struct BothClicked : Gesture {
    static constexpr std::string_view name = "both_clicked";
};

using Events = bricks::utility::type_list::type<Pressed, Released, Clicked, DoubleClicked, HoldStarted, HoldEnded,
                                                BothClicked>;

} // namespace bricks::buttons
