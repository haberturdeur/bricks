# Gestures of a group of buttons

[`Group<N>`](../include/bricks/buttons/group.hpp) turns the levels of `N`
buttons (1 to `max_buttons`, 16) into gestures: for each button `pressed`,
`released`, `clicked`, `double_clicked`, `hold_started` and `hold_ended`, and
`chord_clicked` for clicks of two or more buttons together. `Pair` is
`Group<2>`. Every event carries its group's id (`_group`, given when the group
is made), which button (`_button`, from 0 in the order the group was given its
buttons, or `Group::chord` for a chord), when the gesture began and when it
happened, and the status of every button of the group as it is told
(`Released`, `Pressed` or `Holding`). A chord also carries the set of its
buttons, `_buttons`, bit `i` for button `i`. `Group::status()` reads the
statuses at any time, and `Group::held()` the debounced levels.

## How the parts connect

- [`events.hpp`](../include/bricks/buttons/events.hpp): the event types and
  their type list `Events`, `Statuses` and `Mask`. Each event is a bricks event
  in the sense of the [events component](../../events/docs/dispatch.md): it
  names itself (`NamedEvent`) and is trivially copyable, so an ESP-IDF event
  loop can carry it.
- [`group.hpp`](../include/bricks/buttons/group.hpp): the state machine. It
  touches no hardware: `tick(now, held, receiver)` is given the time in ms and
  whether each button is held, and sends each event to `receiver.send(event)`,
  any receiver of `Events` (`AcceptsEvents`). Host tests and a firmware's main
  loop give it their own receiver.
- [`idf.hpp`](../include/bricks/buttons/idf.hpp): the board's side.
  `GpioGroup<N>` (`GpioPair` for two) reads `N` pins that a button connects to
  ground, with their pull-ups. `EventBase` is the events' `events::Base`
  (`BRICKS_BUTTONS_EVENT`, defined in `idf.cpp`), and `LoopSender` a receiver
  that posts every event to an `events::EventLoop`, whose handlers then run on
  the loop's task. A firmware that keeps its state on its main loop gives the
  events a basic loop without a task, posts with no wait, and calls the loop's
  `run` in each pass, so that the handlers run on the main loop too; or it
  gives `tick` a receiver of its own, which then runs on the main loop
  directly.

## The state machine

Each button is debounced first: a level counts once it has stayed for
`debounce_ms` (20 ms), so a contact's chatter makes no press. A button held as
the group is made counts as held, but makes no press until it is let go and
pressed again.

From released, a press is `pressed`. Held past `hold_ms` (500 ms) it is
`hold_started`, and its release `released` then `hold_ended`. Let go sooner, it
is `released`, and waits `click_ms` (200 ms): a second press within it is
`pressed`, and its release `released` then `double_clicked`; else the wait ends
in `clicked`. Every event but a click is sent in the `tick` that finds it.

## Chords

A click is held back for a chord. Clicks of different buttons that overlap, or
come within `both_gap_ms` (50 ms) of each other, are one cluster, gathered in
the order of their presses: a click joins the cluster when it was pressed no
later than `both_gap_ms` after the cluster's last release, and no click of its
button is in it yet. A cluster of every button of the group is complete. Any
other waits until `both_wait_ms` (300 ms) after its last release for more
clicks. Then a cluster of one click sends that `clicked`; a cluster of two or
more sends one `chord_clicked` with its buttons in `_buttons`, from its first
press to its last release, and none of its clicks. Only clicks make chords: a
hold or a double click of one button while others click stays its own.

So a click reaches a game about 300 ms after its release, a chord of some of a
group's buttons 300 ms after its last release, a chord of all of them as soon
as its last click is known, and a double click at once. A group of one button
has no other to wait for: its click comes as soon as `click_ms` is over. A
click is known `click_ms` after its release, so a click only joins another's
cluster when it is let go within about 100 ms of it; clicks pressed together
are let go that close, and clicks one after the other are not.

For two buttons this is the click of both that the gestures were ported with:
the two clicks are every button, so the chord is sent once the second is
known, and a single click waits 300 ms after its release.

## Why

The state machine, its timings and its click of both come from the button
library of the tet-jaculus firmware, written for a board with two buttons; it
is ported here to be shared, without its hardware, so that host tests drive it.
The port adds the debounce: the original took every change of level between
two ticks as an edge, so a bouncing contact could make a double click. Its
events become bricks events, sent to a receiver or posted to an event loop,
instead of lists that the caller read back. The timings are the original's; no
reason for their values is recorded.

The group generalizes the pair for boards with more buttons, such as Tet's
Logic boards, whose crosses have five each. The click of both becomes a chord
of any two or more, reported as one event with the set of its buttons rather
than an event for each set: a group of five has 26 such sets, and a firmware
that wants names for them maps the mask itself. A chord short of every button
waits the same 300 ms after its last release, so a third click that comes in
time joins it, and a chord of every button cannot grow, so it goes at once, as
the click of both did.

Events have one size and type for groups of any size, rather than a template
per `N`: an ESP-IDF event loop copies a fixed-size payload chosen by the
event's id, and one `events::Base` with one id per event lets groups of
different sizes post to one loop, told apart by `_group`. `Statuses` packs two
bits a button into 32, which bounds a group at 16 buttons, as does the 16-bit
`Mask`.

## Tests

[`group_tests.cpp`](../test/group_tests.cpp), in the `buttons/test` CMake/CTest
suite, drives groups every 10 ms. Of two buttons: a click, a double click, a
hold, a click of both and clicks one after the other, bounces at both ends of a
press, and a button held from the start. Of one button: its click, which does
not wait for a chord, double click and hold. Of four and five: each button's
click, double click and hold; chords of two, three and every button; a chord
pressed and let go staggered; a click just within the gap of another's and one
just beyond it; a late click that joins a waiting chord; a hold beside a chord;
bouncing chords; and buttons held from the start, which join no chord until let
go and pressed again. `idf.hpp` is built by a firmware that uses it; nothing
here is run on hardware.
