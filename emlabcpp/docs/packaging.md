# emlabcpp ESP-IDF packaging

This component makes upstream emlabcpp available to ESP-IDF consumers for
embedded C++ helpers. [`CMakeLists.txt`](../CMakeLists.txt) registers an IDF
component, fetches the upstream Git repository without a fixed revision and links `emlabcpp::emlabcpp`, and exports its include directory
through the component interface. It adds no local runtime implementation.

Fetching/linking upstream keeps the wrapper small and leaves library behaviour
with upstream. The current unpinned reference trades a simple setup for builds
whose dependency contents may change. The repo records no owner rationale for
that revision policy; it should not be described as a reproducible pin.

There is no standalone wrapper test suite. An ESP-IDF consumer build checks
fetch/configure/include/link integration, not correctness of upstream features.
Dependency changes should record the selected version/revision and consumer
build evidence in the same change. Upstream documentation governs its own API;
this doc governs the wrapper's behaviour.
