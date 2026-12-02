# Deterministic device simulation

Schwi runs stateful devices and typed events on a host, letting protocol and
game tests control time without physical boards. [`Simulation` and `SimContext`](../include/bricks/schwi/core.hpp)
register reusable device classes, instantiate devices, schedule actions and
execute handlers against device state. Absolute `at` scheduling and relative
`after` scheduling share one timeline; scheduling into the past fails.
`run_until`/`run_for` retain work beyond their stopping boundary.

The default radio uses configured distance-to-RSSI reachability and a shared
FIFO medium. Each broadcast occupies `delivery_delay` (default 1 ns); concurrent
requests queue rather than creating realistic RF collisions. Successful arrivals
feed the separate [packet-processing model](packet-processing.md).
The [optional radio backend](radio.md) changes this medium model.

Seeded runs with the same setup/order make failures reproducible. Device-class
handles identify reusable definitions in-process; they are not persistent IDs
for storage or RNG seeding. A simulation cannot be copied or moved because
callbacks/backends refer to its stable address.

A small default model keeps host checks fast and independent of ns-3. Its
serialization and reachability assumptions make it useful for protocol logic,
not calibrated radio predictions. The separate ns-3 backend makes fidelity an
explicit dependency choice (commit `b7e4930`). No broader historical owner
rationale is recorded.

[`schwi_tests.cpp`](../tests/src/schwi_tests.cpp) covers the core. Configure with
`cmake -S schwi -B /tmp/schwi-doc-check`, build and run CTest. This default suite
also exercises movement, queues and radio-adapter contracts; ns-3 checks require
an enabled backend. [README examples](../README.md) demonstrate the public API.
