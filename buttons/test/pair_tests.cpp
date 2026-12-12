// The pair's gestures on scripted timelines (docs/gestures.md): a click, a double click, a hold, a click of both, and
// bounces, which make no gesture; a button held from the start makes none until it is let go.
#include "bricks/buttons/pair.hpp"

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

/// What a game would hear: `<button>:<event>`, `both` for a click of both.
struct Log {
    std::vector<std::string> _heard;
    std::vector<Gesture> _gestures;

    template <typename Event>
    void send(const Event& event) {
        _heard.push_back((event._button == Pair::both ? std::string("both") : std::to_string(event._button)) + ":" +
                         std::string(Event::name));
        _gestures.push_back(event);
    }
};

static_assert(bricks::events::AcceptsEvents<Log, Events>);

/// A pair ticked every 10 ms, as a main loop does, from `now`.
struct Bench {
    Pair _pair{{false, false}, 0};
    Log _log;
    Ms _now = 0;
    std::array<bool, 2> _held{};

    void run(Ms duration) {
        for (const auto end = _now + duration; _now < end;) {
            _now += 10;
            _pair.tick(_now, _held, _log);
        }
    }

    void set(std::size_t button, bool held, Ms then) {
        _held[button] = held;
        run(then);
    }

    std::vector<std::string> take() {
        return std::exchange(_log._heard, {});
    }
};

using Heard = std::vector<std::string>;

void a_click() {
    Bench bench;
    bench.set(0, true, 100);
    require(bench.take() == Heard{"0:pressed"}, "a press is told at once, once debounced");
    require(bench._pair.status()[0] == Status::Pressed, "and the button reads pressed");
    bench.set(0, false, 200);
    require(bench.take() == Heard{"0:released"}, "its release too, but no click yet: a second press may follow");
    bench.run(400);
    require(bench.take() == Heard{"0:clicked"}, "then a click, once it waited for the other button's");
    require(bench._log._gestures.back()._start == 30 && bench._log._gestures.back()._time == 130,
            "from the debounced press to the debounced release");
}

void a_double_click() {
    Bench bench;
    bench.set(1, true, 80);
    bench.set(1, false, 80);
    bench.set(1, true, 80);
    bench.set(1, false, 600);
    require(bench.take() == Heard{"1:pressed", "1:released", "1:pressed", "1:released", "1:double_clicked"},
            "a second press within the click time makes a double click, and no click");
}

void a_hold() {
    Bench bench;
    bench.set(0, true, 600);
    require(bench.take() == Heard{"0:pressed", "0:hold_started"}, "held past half a second, a press is a hold");
    require(bench._pair.status()[0] == Status::Holding, "and reads holding");
    bench.set(0, false, 600);
    require(bench.take() == Heard{"0:released", "0:hold_ended"}, "its release ends it, without a click");
}

void a_click_of_both() {
    Bench bench;
    bench._held = {true, true};
    bench.run(100);
    bench.set(0, false, 20);
    bench.set(1, false, 600);
    require(bench.take() == Heard{"0:pressed", "1:pressed", "0:released", "1:released", "both:both_clicked"},
            "clicks of both together are one click of both, in place of the two");

    bench.set(0, true, 80);
    bench.set(0, false, 150);
    bench.set(1, true, 80);
    bench.set(1, false, 600);
    require(bench.take() == Heard{"0:pressed", "0:released", "1:pressed", "1:released", "0:clicked", "1:clicked"},
            "clicks one after the other stay two");
}

void bounces() {
    Bench bench;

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

} // namespace

int main() {
    a_click();
    a_double_click();
    a_hold();
    a_click_of_both();
    bounces();
    held_from_the_start();
    std::cout << "Button pair: click, double click, hold, click of both, bounces and a button held from the start passed\n";
}
