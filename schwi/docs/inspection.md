# Simulation inspection

A run can be inspected as a timeline, network topology and causal event graph.
[`core.hpp`](../include/bricks/schwi/core.hpp) records operational `log()` entries
and scheduled `trace()` entries with parent/child IDs.
[`testing.hpp`](../include/bricks/schwi/testing.hpp) prints them for host tests.
[`visualization.hpp`](../include/bricks/schwi/visualization.hpp) exports JSON with
format `bricks.schwi.visualization`, schema version 1, device metadata and radio
configuration/backend identity. `VisualizationNamingRegistry` overrides exported
type keys and display names.

[`inspector.html`](../examples/inspector.html) loads or accepts pasted export
JSON; [`export_visualization.cpp`](../examples/export_visualization.cpp) generates
a small sample. Queue and radio examples use the same export path.

Separate operational and scheduled traces let a reader connect visible packet
outcomes to their causes, including processing delays, without conflating every
inline operation with a scheduled event. Explicit names let exports avoid
relying on compiler-specific type names. These are implementation trade-offs;
the original owner's reasons for the schema/UI are unknown.

The core [host tests](../tests/src/schwi_tests.cpp) exercise exported data and
trace behaviour. Building/running the export example checks artifact generation;
interactive inspector behaviour also needs a browser check. JSON schema changes
must keep the exporter and inspector consistent.
