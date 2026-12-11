# Browser embedding

`schwi/web` was imported from `feat-schwi-playground` commit `1afc8be` to provide
an embeddable controller and visualizer for the requested game development page.
The current C++ scheduler/radio implementation is retained. The headless
`Simulator` serializes load/seek/input calls, deduplicates events and distinguishes
replayed observations. `mountVisualizer` owns its view and subscriptions but not
the simulator; callers dispose each separately.

The optional generic Wasm catalog supports browser-authored handlers. These are
ordinary application JavaScript. See the [library entry point](../web/README.md)
for embedding examples, interfaces, replay responsibilities and build commands.
