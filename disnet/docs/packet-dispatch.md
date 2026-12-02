# Typed packet dispatch

Applications register handlers for packet types instead of inspecting byte tags
in every receive callback. [`PacketSet` and `PacketMux`](../include/bricks/disnet/mux.hpp)
map each type to its position in a compile-time list. The wire envelope is a
one-byte index followed by the packet's serialized bytes; sender and receiver
must agree on list order. Reordering types changes the protocol.

`PacketMux` connects a transport receive callback to indexed deserialization and
typed handlers, and serializes outgoing packets through
[`utility::serialize`](../../utility/include/bricks/utility/serdes.hpp).
Empty envelopes, unknown indices and failed deserialization do not reach a typed
handler. The tag consumes one byte of the transport payload budget.

Commit `700a846` introduced the indexed mux; `39fb641` reused the shared type
list. The compact tag trades a small header and static dispatch for a shared
schema/order requirement; there is no schema negotiation in this envelope.
No further owner rationale is recorded.

[`mux_protocol_tests.cpp`](../test/mux_protocol_tests.cpp), registered by the
Disnet host suite, checks dispatch and protocol rejection paths.
