// Groups' gestures on scripted timelines (docs/gestures.md): clicks, double clicks and holds of each button, chords of
// two, three and every button, clicks too far apart to be one, and bounces, which make no gesture; a button held from the
// start makes none until it is let go. Groups of 1, 2, 4 and 5 buttons.
#include "bricks/buttons/group.hpp"

#include <cstdlib>
#include <iostream>
#include <source_location>
#include <string>
#include <utility>
#include <vector>

namespace {

using namespace bricks::buttons;

void require(bool ok, const char* message, std::source_location where = std::source_location::current()) {
    if (!ok) {
        std::cerr << where.file_name() << ':' << where.line() << ": " << message << '\n';
        std::abort();
    }
}

/// What a game would hear: `<button>:<event>`, and `chord<mask in binary>:chord_clicked` for a chord.
struct Log {
    std::vector<std::string> _heard;
    std::vector<Gesture> _gestures;
    std::vector<ChordClicked> _chords;

    template <typename Event>
    void send(const Event& event) {
        if constexpr (std::is_same_v<Event, ChordClicked>) {
            std::string mask;

            for (auto bits = event._buttons; bits; bits >>= 1)
                mask.insert(mask.begin(), bits & 1 ? '1' : '0');

            _heard.push_back("chord" + mask + ":" + std::string(Event::name));
            _chords.push_back(event);
        } else {
            _heard.push_back(std::to_string(event._button) + ":" + std::string(Event::name));
        }

        _gestures.push_back(event);
    }
};

static_assert(bricks::events::AcceptsEvents<Log, Events>);

/// A group ticked every 10 ms, as a main loop does, from `now`.
template <std::size_t N>
struct Bench {
    Group<N> _group{{}, 0, 7};
    Log _log;
    Ms _now = 0;
    std::array<bool, N> _held{};

    void run(Ms duration) {
        for (const auto end = _now + duration; _now < end;) {
            _now += 10;
            _group.tick(_now, _held, _log);
        }
    }

    void set(std::size_t button, bool held, Ms then) {
        _held[button] = held;
        run(then);
    }

    /// Presses `buttons` together, holds them `ms`, lets them go together, and waits `after`.
    void chord(std::initializer_list<std::size_t> buttons, Ms ms, Ms after) {
        for (auto button : buttons)
            _held[button] = true;

        run(ms);

        for (auto button : buttons)
            _held[button] = false;

        run(after);
    }

    std::vector<std::string> take() {
        return std::exchange(_log._heard, {});
    }
};

using Heard = std::vector<std::string>;

/// Removes the presses and releases, to read the gestures of a timeline.
Heard gestures(Heard heard) {
    std::erase_if(heard, [](const std::string& each) {
        return each.ends_with(":pressed") || each.ends_with(":released");
    });
    return heard;
}

void a_click() {
    Bench<2> bench;
    bench.set(0, true, 100);
    require(bench.take() == Heard{"0:pressed"}, "a press is told at once, once debounced");
    require(bench._group.status()[0] == Status::Pressed, "and the button reads pressed");
    require(bench._log._gestures.back()._group == 7, "with its group's id");
    bench.set(0, false, 200);
    require(bench.take() == Heard{"0:released"}, "its release too, but no click yet: a second press may follow");
    bench.run(400);
    require(bench.take() == Heard{"0:clicked"}, "then a click, once it waited for the other button's");
    require(bench._log._gestures.back()._start == 30 && bench._log._gestures.back()._time == 130,
            "from the debounced press to the debounced release");
}

void a_double_click() {
    Bench<2> bench;
    bench.set(1, true, 80);
    bench.set(1, false, 80);
    bench.set(1, true, 80);
    bench.set(1, false, 600);
    require(bench.take() == Heard{"1:pressed", "1:released", "1:pressed", "1:released", "1:double_clicked"},
            "a second press within the click time makes a double click, and no click");
}

void a_hold() {
    Bench<2> bench;
    bench.set(0, true, 600);
    require(bench.take() == Heard{"0:pressed", "0:hold_started"}, "held past half a second, a press is a hold");
    require(bench._group.status()[0] == Status::Holding, "and reads holding");
    bench.set(0, false, 600);
    require(bench.take() == Heard{"0:released", "0:hold_ended"}, "its release ends it, without a click");
}

void a_click_of_both() {
    Bench<2> bench;
    bench._held = {true, true};
    bench.run(100);
    bench.set(0, false, 20);
    bench.set(1, false, 600);
    require(bench.take() == Heard{"0:pressed", "1:pressed", "0:released", "1:released", "chord11:chord_clicked"},
            "clicks of both together are one chord of both, in place of the two");
    require(bench._log._chords.back()._button == Pair::chord && bench._log._chords.back()._buttons == Pair::all,
            "which names both buttons");

    bench.set(0, true, 80);
    bench.set(0, false, 150);
    bench.set(1, true, 80);
    bench.set(1, false, 600);
    require(bench.take() == Heard{"0:pressed", "0:released", "1:pressed", "1:released", "0:clicked", "1:clicked"},
            "clicks one after the other stay two");
}

void bounces() {
    Bench<2> bench;

    // A contact that chatters for 10 ms at a time, at each end of a press.
    for (int i = 0; i < 4; ++i) {
        bench._held[0] = !bench._held[0];
        bench.run(10);
    }

    require(bench.take().empty(), "chatter shorter than the debounce time is nothing");
    bench.set(0, true, 100);

    for (int i = 0; i < 4; ++i) {
        bench._held[0] = !bench._held[0];
        bench.run(10);
    }

    bench.set(0, false, 600);
    require(bench.take() == Heard{"0:pressed", "0:released", "0:clicked"}, "a bouncing press is one click");
}

void held_from_the_start() {
    Pair pair({true, false}, 0);
    Log log;

    for (Ms now = 10; now <= 2000; now += 10)
        pair.tick(now, {true, false}, log);

    require(log._heard.empty() && pair.held()[0] && pair.status()[0] == Status::Released,
            "a button held from the start is held, but makes no press");

    for (Ms now = 2010; now <= 3000; now += 10)
        pair.tick(now, {false, false}, log);

    require(log._heard.empty(), "nor does its release");
}

void one_button() {
    Bench<1> bench;
    bench.set(0, true, 80);
    bench.set(0, false, 200);
    require(bench.take() == Heard{"0:pressed", "0:released"}, "a click waits for a second press");
    bench.run(40);
    require(bench.take() == Heard{"0:clicked"} && bench._now == 320,
            "but with no other button to chord with, not for a chord: it comes once the click time is over");

    bench.chord({0}, 80, 80);
    bench.chord({0}, 80, 600);
    require(gestures(bench.take()) == Heard{"0:double_clicked"}, "a double click");
    bench.chord({0}, 600, 600);
    require(gestures(bench.take()) == Heard{"0:hold_started", "0:hold_ended"}, "a hold");
    require(bench._group.status().size() == 1, "its statuses are of one button");
}

template <std::size_t N>
void each_button_alone() {
    for (std::size_t button = 0; button < N; ++button) {
        Bench<N> bench;
        const auto name = std::to_string(button);
        bench.chord({button}, 80, 600);
        require(gestures(bench.take()) == Heard{name + ":clicked"}, "each button clicks");
        bench.chord({button}, 80, 80);
        bench.chord({button}, 80, 600);
        require(gestures(bench.take()) == Heard{name + ":double_clicked"}, "and double clicks");
        bench.chord({button}, 600, 600);
        require(gestures(bench.take()) == Heard{name + ":hold_started", name + ":hold_ended"}, "and holds");
        require(bench._group.status().size() == N, "statuses of the whole group");
    }
}

void chords_of_four() {
    Bench<4> bench;
    bench.chord({1, 3}, 80, 600);
    require(gestures(bench.take()) == Heard{"chord1010:chord_clicked"}, "two of four make a chord of those two");

    bench.chord({0, 1, 2}, 80, 600);
    require(gestures(bench.take()) == Heard{"chord111:chord_clicked"}, "three of four, a chord of three");

    bench.chord({0, 1, 2, 3}, 80, 600);
    require(gestures(bench.take()) == Heard{"chord1111:chord_clicked"}, "all four, a chord of all");
    require(bench._log._chords.back()._button == Group<4>::chord && bench._log._chords.back()._buttons == Group<4>::all,
            "of every button");

    // Pressed one after another, each overlapping the one before; let go one after another.
    const auto then = bench._now;
    bench.set(0, true, 40);
    bench.set(1, true, 40);
    bench.set(2, true, 40);
    bench.set(0, false, 20);
    bench.set(1, false, 20);
    bench.set(2, false, 600);
    require(gestures(bench.take()) == Heard{"chord111:chord_clicked"}, "staggered but overlapping, still one chord");
    require(bench._log._chords.back()._start == then + 30 && bench._log._chords.back()._time == then + 190,
            "from the first press to the last release");
}

void a_near_miss() {
    Bench<4> bench;
    // Short clicks, so that the second's comes while the first still waits for a chord.
    bench.chord({0}, 30, 40);
    bench.chord({2}, 30, 600);
    require(gestures(bench.take()) == Heard{"chord101:chord_clicked"}, "a click within the gap of another's is a chord");

    bench.chord({0}, 30, 60);
    bench.chord({2}, 30, 600);
    require(gestures(bench.take()) == Heard{"0:clicked", "2:clicked"}, "one just beyond it is not");
}

void chords_of_five() {
    Bench<5> bench;
    bench.chord({3, 4}, 80, 600);
    require(gestures(bench.take()) == Heard{"chord11000:chord_clicked"}, "two of five");
    bench.chord({0, 2, 4}, 80, 600);
    require(gestures(bench.take()) == Heard{"chord10101:chord_clicked"}, "three of five");
    bench.chord({0, 1, 2, 3, 4}, 80, 600);
    require(gestures(bench.take()) == Heard{"chord11111:chord_clicked"}, "all five");

    // A chord short of every button waits after its last release for more: a third click that comes in time joins it.
    bench.set(0, true, 20);
    bench.set(1, true, 60);
    bench.set(0, false, 0);
    bench.set(1, false, 40);
    bench.chord({2}, 30, 600);
    require(gestures(bench.take()) == Heard{"chord111:chord_clicked"}, "a late member joins a waiting chord");

    // A chord, then a hold of another button: the hold is no click, so the chord stays of two.
    bench.chord({0, 1}, 80, 0);
    bench.set(4, true, 600);
    bench.set(4, false, 600);
    require(gestures(bench.take()) == Heard{"chord11:chord_clicked", "4:hold_started", "4:hold_ended"},
            "only clicks make chords");
}

void bounces_in_a_chord() {
    Bench<5> bench;

    for (int i = 0; i < 4; ++i) {
        bench._held[1] = !bench._held[1];
        bench._held[3] = !bench._held[3];
        bench.run(10);
    }

    require(bench.take().empty(), "chatter of two buttons is nothing");
    bench.chord({1, 3}, 80, 0);

    for (int i = 0; i < 4; ++i) {
        bench._held[1] = !bench._held[1];
        bench.run(10);
    }

    bench.run(600);
    require(gestures(bench.take()) == Heard{"chord1010:chord_clicked"}, "a bouncing release stays one chord");
}

void held_from_the_start_of_five() {
    Group<5> group({false, true, false, false, true}, 0);
    Log log;
    std::array<bool, 5> held{false, true, false, false, true};

    for (Ms now = 10; now <= 1000; now += 10)
        group.tick(now, held, log);

    require(log._heard.empty() && group.held()[1] && group.held()[4], "buttons held from the start make no press");

    held[0] = true;

    for (Ms now = 1010; now <= 1100; now += 10)
        group.tick(now, held, log);

    held = {};

    for (Ms now = 1110; now <= 2000; now += 10)
        group.tick(now, held, log);

    require(gestures(log._heard) == Heard{"0:clicked"}, "nor join a chord with one pressed after");

    held = {false, true, false, false, true};

    for (Ms now = 2010; now <= 2100; now += 10)
        group.tick(now, held, log);

    held = {};

    for (Ms now = 2110; now <= 3000; now += 10)
        group.tick(now, held, log);

    require(gestures(log._heard) == Heard{"0:clicked", "chord10010:chord_clicked"}, "but count once let go");
}

} // namespace

int main() {
    a_click();
    a_double_click();
    a_hold();
    a_click_of_both();
    bounces();
    held_from_the_start();
    one_button();
    each_button_alone<2>();
    each_button_alone<4>();
    each_button_alone<5>();
    chords_of_four();
    a_near_miss();
    chords_of_five();
    bounces_in_a_chord();
    held_from_the_start_of_five();
    std::cout << "Button groups of 1, 2, 4 and 5: clicks, double clicks, holds, chords, near misses, bounces and buttons "
                 "held from the start passed\n";
}
