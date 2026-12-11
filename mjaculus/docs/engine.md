# JavaScript engine and native bindings

mJaculus supplies the standalone C++20 Jaculus-compatible API,
backed by mQuickJS. Code is in `src/runtime.cpp`, with public wrappers in
`include/jac/machine/`. CMake generates target-width atoms and ROM tables from
pinned mQuickJS sources; `src/stdlib.c` defines the embedded library.

An application loads JavaScript at run time through it, while its data types stay
native. The historical reason for choosing this particular
mQuickJS revision over other engines is not recorded here.

`test/runtime.cpp` exercises native calls, retained GC roots, multiple contexts,
exceptions, watchdogs and memory exhaustion. Arena limits exclude native allocations;
PSRAM placement and whole-firmware memory use require platform integration and
measurement.

## Supported interface

- `MachineBase`: initialize, context, script eval, native exports, watchdog,
  interrupt, and `ComposeMachine` mixins.
- `ContextRef`: raw context access, global object, pending exception.
- `Value`: rooted copies, predicates, `from`, `to`, `fromJSON`, `toString`,
  undefined and null. `ConvTraits<T>::from/to` supports application conversions.
- `Object`: create, typed get/set by string or index, method invoke.
- `Array`: create, indexed access, length (dense arrays, as required by mQuickJS).
- `Function`: typed call/callThis. `FunctionFactory::newFunction` accepts typed
  lambdas (including captures), mutable lambdas, and function pointers. Missing
  arguments become undefined. Exceptions cross the C boundary as JS errors;
  JS exceptions become `jac::Exception` (a `std::runtime_error`).

```cpp
jac::MachineBase machine;
machine.setMemoryLimit(128 * 1024); // Set before initialize.
machine.initialize();
jac::FunctionFactory ff(machine.context());
machine.newModule("native", [&](jac::Module& module) {
    module.addExport("add", ff.newFunction([](int a, int b) { return a + b; }));
});
auto sum = machine.eval("__mjaculusModules.native.add(20, 22)").to<int>();
```

`newModule` eagerly builds an export object in `__mjaculusModules[name]`.
Resolve authoring imports to these objects at build time.
It does not implement ES module loading. `EvalFlags::Module` fails explicitly.
The default arena holds 16K words (64 KiB on 32-bit targets, 128 KiB on
64-bit hosts). Memory limits bound the mQuickJS arena, not C++ wrapper/callback allocations.
Callbacks remain registered until machine destruction; `FunctionFactory::make` makes any number of functions, each with
a small number of its own (`State::data`), of one registered with `add`,
or with `addVariadic` for any number of arguments. Destroyed machines clear
the callback table; retained values keep their context alive but cannot call
those native callbacks. Avoid callback captures that own their own machine.

Every C++ value uses a stable GC root updated by mQuickJS's moving collector.
Copies share that root. Never retain raw `getVal()` values across allocating
engine calls without a root. Values cannot be transferred between contexts.
Use each machine on a single thread; watchdog checks interrupt JS execution,
not a blocking C++ callback. Reset the watchdog before each execution budget.

## Deliberately omitted or changed

No QuickJS runtime handle, refcount/weak wrappers, atoms, promises/jobs, ES module
loader, filesystem, event loop, timer plugins, or QuickJS allocator hooks. Native
class bindings and ArrayBuffer convenience wrappers are not ported. Typed arrays
remain available through mQuickJS's JS API. Numeric conversions support booleans,
32-bit integers, float/double and strings; JavaScript numbers have double precision.
The upstream mQuickJS language/builtin subset applies; transpiling syntax does
not add Map/Set, weak collections, promises, sparse arrays or Object.freeze.
Scripts can be built with esbuild and TypeScript.
