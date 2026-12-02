# Versioned state repository

Chantry keeps one authoritative self-owned state and the remote states a device
has learned. Callers can ask whether a state is known, require a minimum update
time, advertise known versions, or retrieve selected snapshots for peers.

[`Repository`](../include/bricks/chantry/repository.hpp) stores self separately
from its address-keyed remote map. `update_self` delegates to the versioned state;
`replace` rejects the self address and delegates remote acceptance to that state's
`replace`. A rejected replacement can still leave a default remote map entry,
because the current implementation uses `operator[]` before validation.
`get`, `find`, `has`, `versions`, and `snapshot` include self;
`snapshot` skips unknown owners. `get(owner, min_updated_at)` accepts equality.
Update and replacement convert an empty `optional<bool>` to `false`.

The `Versioned` concept requires serializable state, unsigned versions and times,
and snapshot/update/replace operations. It leaves comparison, version increments
and invalid-state handling to the supplied state controller. TET supplies one in
[`Runner.hpp`](../../tet/include/Runner.hpp). Chantry itself sends no packets,
persists nothing and provides no locking or remote-state expiry.

This separation lets repository storage serve different versioned state types
without embedding transport or game-engine policy. Self ownership is protected
from incoming remote replacements. These are structural trade-offs visible in
the implementation; the original owner's reasons are not recorded. Commit
`4091697` introduced the repository.

[`concept_tests.cpp`](../test/concept_tests.cpp) exercises the concept and
repository. Configure host checks with `cmake -S chantry/test -B /tmp/chantry-doc-check`,
then build and run CTest there.
