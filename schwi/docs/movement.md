# Seeded movement and callbacks

Simulated players can dwell at objectives, choose destinations by weight and
travel at sampled speeds. [`movement.hpp`](../include/bricks/schwi/movement.hpp)
provides `ObjectiveMovement` and `start_objective_movement`; periodic position
updates feed the same geometry used for radio reachability. Strategies can
choose weights based on current game state. Its `MovementHandle` tells where somebody is
going, and stops them, or pauses them so that somebody else may move the device; resumed, they go on from there.

[`core.hpp`](../include/bricks/schwi/core.hpp) provides per-class periodic movement
callbacks and simulation RNG support. With the same seed and setup order the
movement is reproducible. The setup defines class identity and device order;
process-global class handles are not stable random seeds. Recurring movement
needs a bounded simulation run when it continues scheduling future work.

Commit `adfe837` introduced seeded movement and per-class callbacks. The model
lets network tests vary proximity while replaying the same scenario, and keeps
game-specific strategy outside core scheduling. The exact original owner's
motivation for the weighting model is not recorded.

[`movement_tests.cpp`](../tests/src/movement_tests.cpp) and
[`movement_callback_tests.cpp`](../tests/src/movement_callback_tests.cpp) run in
the Schwi suite. [`objective_movement.cpp`](../examples/objective_movement.cpp)
and [`cpp_game.cpp`](../examples/cpp_game.cpp) show scenarios and state-driven
movement; the README contains configuration examples.
