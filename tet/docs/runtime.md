# Current game runtime

TET connects device events, a Jaculus game class, hardware rendering and remote
state discovery. This document describes the existing C++ runtime. The
[interface draft](../design/README.md) and [implementation plan](../design/IMPLEMENTATION_PLAN.md)
are the current proposed direction, including features this runtime lacks.
Use [TET's domain language](../CONTEXT.md) when working on that direction.

[`Device.hpp`](../include/Device.hpp) defines the typed device contract.
[`Engine.hpp`](../include/Engine.hpp) supplies `JaculusEngine`, codec registration,
event dispatch, JSON state serialization and context-aware decoding. It accepts
one game class; a second registration fails. Primitive states (including boolean)
and payload-free events are supported. Generic `jac::Value` deserialization
returns no value because parsing needs a live engine context.

[`Runner`](../include/Runner.hpp) binds device events to the engine. `start` and
`pause` gate local event processing; they do not initiate network discovery.
`tick(now)` renders/applies hardware output and updates the repository's self
state. `poll(now)` separately advertises all known owner versions, defaulting to
a 1000 ms interval. A receiver requests unknown/newer owners and can receive
snapshots relayed by peers. `StateController` accepts strictly newer remote
versions. State pushes are decoded/validated before repository replacement;
remote packets cannot overwrite self-owned state. Polling/sync can continue
while paused.

The implementation composes Chantry's repository with Disnet's typed packet mux.
Remote state is a network-repopulated cache. Advertisement/request/push messages
are cache traffic rather than durable game events.

The [recorded owner discussion](../HANDOFF.md) explains the independent
advertisement period and that joining waits for an established node's next
advertisement. It also records the decision to keep remote caches out of permanent
snapshot wear calculations. Event persistence and local-state restoration were
planned with Chronicler but are not wired into this Runner. That earlier handoff
deferred replay as too complex; the later interface draft now proposes replay and
audit, so the handoff's deferral is historical rather than current product scope.

The implemented pause gate is narrower than the proposed game-time/queue freeze.
The current runtime does not implement the draft's distributed counter,
pattern validator, deterministic history, audit barrier or correction replay.
[`runner_schwi_tests.cpp`](../test/runner_schwi_tests.cpp) is the host integration
suite (`cmake -S tet/test -B /tmp/tet-doc-check`); it fetches Jaculus v0.0.12.
IDF `test_apps` and `examples/basic` are firmware integration entry points.
