# Compile-time type lists

Components share one representation for ordered type sets used in event lists,
packet protocols and compile-time constraints.
[`typelist.hpp`](../include/bricks/utility/typelist.hpp) exposes `TypeList` and
`type_list` operations for membership, indexing, transformations and predicates,
including a variant representation. Order matters when callers use an index as
an event ID or packet tag.

[`events::Base`](../../events/include/bricks/events.hpp),
[`disnet::PacketSet`](../../disnet/include/bricks/disnet/mux.hpp), and
[TET's engine contracts](../../tet/include/Engine.hpp) consume the shared list.
Commit `08eddf4` added it and `39fb641` replaced component-specific lists with
it. Sharing those operations reduces competing representations while leaving
runtime event storage and dispatch to each component. No additional owner
reason or rejected alternative is recorded.

[`typelist_tests.cpp`](../test/typelist_tests.cpp) checks the compile-time API;
it is part of the `utility/test` CMake/CTest suite.
