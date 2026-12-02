# ESP-IDF exception reporting

Failures can carry the IDF error, failing expression and C++ source location
through to the terminal instead of losing that context at termination.
[`exceptions.hpp`](../include/bricks/exceptions.hpp) implements the whole API.

`Exception<TBase>` adds `TracedException` location data to a standard exception
and lazily builds `what()`. If message construction fails, it returns the base
message. `IDF` stores an `esp_err_t` and expression text. `CHECK_IDF_ERROR(expr)`
evaluates the expression once, returns normally for `ESP_OK`, and otherwise
throws a traced `IDF` exception. `setup_handler` installs a terminate handler
that reports standard exceptions via `esp_system_abort`, distinguishes unknown
exceptions, and exits when no exception is active.

Wrapping errors preserves ordinary C++ exception handling while retaining IDF
context. Lazy message construction and fallback keep diagnostics available when
formatting cannot allocate. This rationale follows from the implementation;
the owner's original decision to use exceptions is not recorded. Firmware must
be configured to support C++ exceptions.

[`example/main/main.cpp`](../example/main/main.cpp) is the usage/integration
entry point. There is no dedicated host suite for this component. IDF compilation
and on-device termination output are separate checks; neither is claimed by this
documentation bootstrap.
