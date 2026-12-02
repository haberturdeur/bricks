# Earlier Disnet implementation

`disnet_old` contains a separate ESP-IDF network stack with broadcast, reliable
acknowledgments and segmented transfers. It shares the `bricks::disnet` namespace
and include names with the newer component; choose one implementation in a build.
The current generic stack is documented under [disnet/docs](../../disnet/docs/README.md).

[`Node` and `Node::Channel`](../include/bricks/disnet.hpp) expose the API.
[`core.cpp`](../core.cpp) handles node/radio lifecycle and basic traffic,
[`reliable.cpp`](../reliable.cpp) implements reliable-message handling, and
[`segmented.cpp`](../segmented.cpp) manages larger-transfer sessions. `Kconfig`
controls optional diagnostics; configuration includes segmentation limits and
storage hooks.

The split retains an earlier ESP-NOW-specific approach beside the generic
transport/router rewrite (commit `ebf9061`). The directory is present in the
working tree but untracked at this documentation baseline; the repo does not
record an owner policy for keeping or retiring it. Its reliability/segmentation
features must not be assumed present in the replacement component.

[`tests/CMakeLists.txt`](../tests/CMakeLists.txt) uses ESP-IDF/FreeRTOS host shims.
Configure with `cmake -S disnet_old/tests -B /tmp/disnet-old-doc-check`, build and
run CTest. `test_apps/multi_dut` contains separate board
roles and a pytest integration entry point; host tests do not establish radio
success between physical boards.
