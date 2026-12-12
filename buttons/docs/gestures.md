# Gestures of two buttons

[`Pair`](../include/bricks/buttons/pair.hpp) turns two buttons' levels into
gestures: for each button `pressed`, `released`, `clicked`, `double_clicked`,
`hold_started` and `hold_ended`, and `both_clicked` for clicks of both at once.
Every event carries which button (`_button`, 0 or 1, or `Pair::both`), when the
gesture began and when it happened, and the status of both buttons as it is
told (`Released`, `Pressed` or `Holding`). `Pair::status()` reads the statuses
at any time, and `Pair::held()` the debounced levels.

## How the parts connect

- [`events.hpp`](../include/bricks/buttons/events.hpp): the event types and
  their type list `Events`. Each is a bricks event in the sense of the
  [events component](../../events/docs/dispatch.md): it names itself
  (`NamedEvent`) and is trivially copyable, so an ESP-IDF event loop can carry it.
- [`pair.hpp`](../include/bricks/buttons/pair.hpp): the state machine. It touches
  no hardware: `tick(now, held, receiver)` is given the time in ms and whether
  each button is held, and sends each event to `receiver.send(event)`, any
  receiver of `Events` (`AcceptsEvents`). Host tests and a firmware's main loop
  give it their own receiver.
- [`idf.hpp`](../include/bricks/buttons/idf.hpp): the board's side.
  `GpioPair` reads two pins that a button connects to ground, with their
  pull-ups. `EventBase` is the events' `events::Base` (`BRICKS_BUTTONS_EVENT`,
  defined in `idf.cpp`), and `LoopSender` a receiver that posts every event to
  an `events::EventLoop`, whose handlers then run on the loop's task. A
  firmware that keeps its state on its main loop gives the events a basic loop
  without a task, posts with no wait, and calls the loop's `run` in each pass,
  so that the handlers run on the main loop too.

## The state machine

Each button is debounced first: a level counts once it has stayed for
`debounce_ms` (20 ms), so a contact's chatter makes no press. A button held as
the pair is made counts as held, but makes no press until it is let go and
pressed again.

From released, a press is `pressed`. Held past `hold_ms` (500 ms) it is
`hold_started`, and its release `released` then `hold_ended`. Let go sooner, it
is `released`, and waits `click_ms` (200 ms): a second press within it is
`pressed`, and its release `released` then `double_clicked`; else the wait ends
in `clicked`. A click is held back for `both_wait_ms` (300 ms) after its release;
a click of the other button in that time, overlapping it or within
`both_gap_ms` (50 ms), makes the two one `both_clicked`, and neither is sent.
Every other event is sent in the `tick` that finds it. So a click reaches a game
about 300 ms after its release, and a double click at once.

## Why

The state machine, its timings and its click of both come from the button
library of the tet-jaculus firmware, written for a board with two buttons; it
is ported here to be shared, without its hardware, so that host tests drive it.
The port adds the debounce: the original took every change of level between
two ticks as an edge, so a bouncing contact could make a double click. Its
events become bricks events, sent to a receiver or posted to an event loop,
instead of lists that the caller read back. The timings are the original's; no
reason for their values is recorded.

## Tests

[`pair_tests.cpp`](../test/pair_tests.cpp), in the `buttons/test` CMake/CTest
suite, drives the pair every 10 ms through a click, a double click, a hold, a
click of both and clicks one after the other, bounces at both ends of a press,
and a button held from the start. `idf.hpp` is built by a firmware that uses it;
nothing here is run on hardware.
