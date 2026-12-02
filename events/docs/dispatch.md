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
double creation; basic-loop destruction deletes its own IDF loop. Do not infer
managed handler cleanup or default-loop deletion merely from wrapper lifetime.

[`concepts.hpp`](../include/bricks/events/concepts.hpp) separately defines portable
contracts for named events and sources/receivers: `on` or `registerHandler`
registers a callback, while `send` receives an event. TET uses these contracts
without needing the ESP-IDF loop implementation. [`idf.hpp`](../include/bricks/events/idf.hpp)
contains IDF event definitions/adapters.

Compile-time membership moves base/ID selection out of callers. Shared type-list
use is recorded by `39fb641`. Keeping callable storage in the managed wrapper
makes its ownership cost explicit. No historical owner explanation of the two
wrapper APIs is recorded. The pointer adapter itself notes a portability caveat
about converting function pointers through `void*`.

[`examples/basic/main/main.cpp`](../examples/basic/main/main.cpp) demonstrates
usage. No dedicated event-loop host test suite exists; portable concepts are also
exercised by TET's host integration. Building the IDF example is the direct
integration check, and is distinct from running it on hardware.
