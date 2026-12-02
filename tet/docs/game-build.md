# Game types and device build selection

A game class expresses logical behaviour, while a hardware adapter maps physical
events and renders device output. [`ts/types`](../ts/types) declares codecs and
the existing game/device APIs. The [lamp class](../examples/basic/game/classes/lamp.ts)
uses a bare boolean, toggled by a payload-free `buttonPressed` event; its
[adapter](../examples/basic/game/adapters/semaphore-lamp.ts) maps both buttons to
that event and renders twelve RGB pixels. The [owner discussion](../HANDOFF.md)
records that button identity is deliberately discarded and hardware-type library
extraction was deferred.

[`build.ts`](../ts/src/build.ts) reads a manifest, selects a link by device ID,
then device type, then fallback `all`, and finds the selected class and adapter.
It type-checks the game project and selected inputs, transpiles them, and emits JavaScript or a C++
header containing game/adapter source for firmware embedding. This current
transpilation path is not a general dependency-bundling implementation of the
new design's per-class artifact contract.

The separation keeps game rules independent of a particular physical device.
Selection avoids loading every game role merely to pick one at runtime; the
[later design](../design/README.md) explicitly ties per-class bundles to Jaculus
memory limits. Implementing that proposed deployment pipeline still requires
its own work; type declarations alone do not provide runtime validation.

`npm run check` and `npm run check:example` in `tet/ts` check current types and
the example. After `npm run build`, `npm test` runs
[`build.test.js`](../ts/test/build.test.js), checking that type errors prevent
output generation and that `oneOf` infers the expected union. That test file is
present locally but currently excluded by the repository's broad `build*` ignore
pattern, so a fresh checkout may lack it until the file is tracked.
The isolated draft is checked using `tet/design/tsconfig.json`; it validates
interface contracts and examples, not gameplay execution. C++ runtime integration
is covered by the [runtime suite](runtime.md).
