# The `Journal` concept

`chronicler::Journal` ([`journal.hpp`](../include/bricks/chronicler/journal.hpp)) names
the part of Chronicler's API that a client may rely on, so that another implementation
can keep the same records on other storage. `Chronicler` satisfies it
(`static_assert(Journal<Chronicler>)` in `chronicler.hpp`) and is the implementation in
use. A bigger device, such as an RPi with an SD card, may keep its journal elsewhere,
while keeping Chronicler's semantics and API: that is why the
journal is an abstraction point.

What it requires:

- `Partition`, where a journal lives (`PartitionHandle` for Chronicler), and
  `data_sector_count(partition)`, the ring's size in sectors;
- sessions: `load(partition, session, dispose_other_sessions)` (empty if the storage
  holds no journal) and `create(...)`;
- `push_preserving(bytes, should_sync, reserve, may_discard, context)`, which refuses
  without changing storage when a record it would overwrite is not discardable, and
  returns the record's `EntryHandle`;
- `iterate(callback, context, scope, order)` over the current session or all sessions,
  oldest or newest first, with each record's `IterationEntry`;
- the sync flags: `mark_synced(handle)` and `mark_synced(index)`, `is_synced(index)`, `get_unsynced()`;
- `read(index, out)`, `entry_id(index)`, `session_id()`, `size()` and
  `max_record_size()`, the largest record.

The concept checks signatures only. What it cannot check is the contract the
[storage doc](storage.md) states for Chronicler: atomic appends, torn records dropped
whole on load, sync flags that survive power loss, handles and ids that stay valid for
a record's life. Another implementation must keep those.

`Partition` and `data_sector_count` were added to
`Chronicler` for it, so that a client opens and sizes a journal without
`detail::Geometry`.
