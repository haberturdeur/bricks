# Serialization and packed sizes

Shared serialization contracts let networking and state code accept application
types without owning their byte format. [`serdes.hpp`](../include/bricks/utility/serdes.hpp)
accepts either `value.serialize()` with `T::deserialize(bytes)`, or ADL functions
`serialize(value)` and `deserialize(std::type_identity<T>{}, bytes)`. Member
serialization takes precedence when both exist. Encoders return byte vectors;
decoders return `optional<T>`. The helper imposes no endianness, schema or
validation beyond those signatures; each codec owns those decisions.

[`packed_size<T>`](../include/bricks/utility/packed_size.hpp) recursively sums
field sizes without struct padding for arithmetic types, enums, arrays and
aggregates with up to 16 members. Aggregate members should use `std::array`
because C-array members confuse its aggregate-initialization member counting.
The result is a size calculation, not an encoder or a guarantee of matching
wire layout on a different architecture.

Commit `56cda52` introduced both helpers; `f1235ee` put APIs in the component
namespace. Member and ADL customization allow owned and external types to share
a contract. Padding-free size calculation supports packet-budget accounting
without treating `sizeof(struct)` as its wire size. These reasons follow from
the interfaces and their callers; further owner rationale is unknown.

[`serdes_tests.cpp`](../test/serdes_tests.cpp) and
[`packed_size_tests.cpp`](../test/packed_size_tests.cpp) cover customization and
size rules. Configure `utility/test`, build and run CTest for host checks.
