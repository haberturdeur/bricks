# mJaculus

A standalone bricks C++20 component providing a Jaculus compatibility layer
backed by mQuickJS. It has no dependency on other bricks components.
Headers retain `jac/machine/...` and the `jac` namespace. Host builds expose
`mjaculus::mjaculus` (also `mjaculus` and the compatibility alias `jac-machine`);
ESP-IDF uses the `mjaculus` component.

## Use as a component

For an ESP-IDF application, add this directory to `EXTRA_COMPONENT_DIRS` before
including ESP-IDF's `project.cmake`, then declare `REQUIRES mjaculus` in the
consuming component. Enable `CONFIG_COMPILER_CXX_EXCEPTIONS=y` in the application.
The self-contained `example/` application demonstrates this:

```sh
idf.py -C mjaculus/example -B /tmp/mjaculus-example-build set-target esp32c3
idf.py -C mjaculus/example -B /tmp/mjaculus-example-build build
```

For a host CMake project:

```cmake
add_subdirectory(path/to/bricks/mjaculus mjaculus_build)
target_link_libraries(my_application PRIVATE mjaculus::mjaculus)
```

## Standalone tests

```sh
cmake -S mjaculus -B /tmp/mjaculus-build -DMJACULUS_BUILD_TESTS=ON
cmake --build /tmp/mjaculus-build -j4
ctest --test-dir /tmp/mjaculus-build --output-on-failure
```

CMake fetches mQuickJS at `7dbcb772e3370951dda120de9ce38a749b5ca6eb`.
Use `FETCHCONTENT_SOURCE_DIR_MQUICKJS` for an offline checkout. A host C compiler
(`MJACULUS_HOST_CC`) builds the ROM generator, including when cross-compiling.
Generated atoms and ROM tables use the target pointer width; nothing is generated
inside the dependency checkout. Engine C sources use upstream-style `-Os`,
including in Debug builds, so watchdog budgets are meaningful. The ROM definition
derives from upstream's MIT licensed `mqjs_stdlib.c` and removes CLI loading, timers and GC globals.

## Interface and design

See [JavaScript engine and native bindings](docs/engine.md) for the compatibility
surface, memory and lifetime rules, unsupported features and rationale.
