# Typed event dispatch

The component gives ESP-IDF event loops typed registration and posting APIs.
[`Base`](../include/bricks/events.hpp) associates event types with an IDF base
symbol and derives numeric IDs from their type-list positions. Reordering the
list changes those IDs. `EventLoop` accepts function pointers or raw IDF handlers;
`EventLoopManaged` owns callable objects, allowing capturing callbacks, and
returns handles for explicit `off` registration removal.

Both use `detail::EventLoopImpl`, with default-loop and basic-loop adapters for
`esp_event`. Posting passes `sizeof(E)` bytes to IDF; this is byte copying, so
payloads must be appropriate for that lifetime and representation. It is not
general C++ object serialization. `post_isr` delegates to IDF's ISR API and its
configuration requirements. Default-loop creation is tracked globally and rejects
double creation; basic-loop destruction deletes its own IDF loop. A basic loop
made without a task of its own (no `task_name` in its `esp_event_loop_args_t`)
dispatches only when its owner calls `run(ticks)`, which runs the handlers on
the calling task; the default loop and a basic loop with a task throw from
`run`. That lets a firmware that keeps its state on one task, such as a main
loop, take events through a loop without handing them to another task. Do not infer
managed handler cleanup or default-loop deletion merely from wrapper lifetime.

[`concepts.hpp`](../include/bricks/events/concepts.hpp) separately defines portable
contracts, without the ESP-IDF loop: `NamedEvent` (an event type with
`static constexpr std::string_view name`, read by `event_name<E>()`),
`HandlesEvent`/`GeneratesEvents` (a source on which `on<E>(handler)` or
`registerHandler<E>(handler)` registers a callback, for each type of an `Events`
type list) and `SendsEvent`/`AcceptsEvents` (a receiver whose `send(event)` takes
each type). So code can require of a type that it generates given events, whatever
produces them. [`idf.hpp`](../include/bricks/events/idf.hpp) contains IDF
event definitions/adapters.

Compile-time membership moves base/ID selection out of callers. Shared type-list
use is recorded by `39fb641`. Keeping callable storage in the managed wrapper
makes its ownership cost explicit. No historical owner explanation of the two
wrapper APIs is recorded. The pointer adapter itself notes a portability caveat
about converting function pointers through `void*`.

[`examples/basic/main/main.cpp`](../examples/basic/main/main.cpp) demonstrates
usage. No dedicated event-loop host test suite exists; nor has `concepts.hpp`
tests of its own. Building the IDF example is the direct
integration check, and is distinct from running it on hardware.
