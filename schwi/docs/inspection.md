# Simulation inspection

A run can be inspected as a timeline, network topology and causal event graph.
[`core.hpp`](../include/bricks/schwi/core.hpp) records operational `log()` entries
and scheduled `trace()` entries with parent/child IDs.
[`testing.hpp`](../include/bricks/schwi/testing.hpp) prints them for host tests.

**Where the records go: `Config::record`.** By default (`Record::Ram`) both are kept in
memory for the whole run: a log entry for every send, delivery and drop (with the payload's
size, not the payload) and a trace entry, with its event type's name as a string, for every
scheduled event. So a long run of many devices holds gigabytes: runs of
100 devices over ns-3 for minutes were killed at an 8 GB cap. There are
three modes:

- `Record::Ram`, the default: in memory, read through `log()` and `trace()`.
- `Record::File`: every entry is written to `Config::record_file` as it happens, one text
  line each (`write_record`), so a long run keeps its full record on disk and only pending
  work in memory. The file is complete once the simulation is destroyed;
  `read_records(path)` reads it back into `Records{log, trace}`. A type can't be read back,
  so a read-back trace entry's `event_type` is `void`; its `event_type_name` is kept.
- `Record::Off`: nothing is kept, for runs nobody inspects.

The mode changes only where entries go: scheduling, event ids and delivery are the same in
all three (`m_next_event_id` advances either way). `log()` and `trace()` are empty unless
`Ram`, so the readers that take a `Simulation` — the visualization export, `testing.hpp`'s
helpers, the web playground — work with `Ram` only; with `File`
they see no entries, and the export can't be rebuilt from a file, as it keys event types
by their `type_index`. The [host tests](../tests/src/schwi_tests.cpp) run one scenario in
each mode and check that the file reads back to what `Ram` kept.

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
