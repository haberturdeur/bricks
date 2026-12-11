# Typed card records

An MFRC522 reader exposes card pages as typed four-byte records, so game code
can read and verify card data without calculating page offsets itself.
[`StateBuilder`, `eager`, and `vector`](../include/bricks/mfrc522.hpp) define a
fixed record prefix with an optional vector tail. Record types must be trivially
copyable and exactly 32 bits. `eager<T>` loads that record when a session begins.

`Reader` initializes hardware, detects a new card and creates a `TypedSession`.
[`mfrc522.cpp`](../src/mfrc522.cpp) supplies hardware operations and software-SPI
transport. `TypedSession` maps records onto pages starting at page 4; vector
capacity is the remaining card pages after the fixed prefix. Out-of-range vector
access fails. Writes return success only after a readback matches the written
word. Failed reads return an empty optional.

The record/page correspondence avoids variable-length layout bookkeeping and
lets bounds be calculated from the configured card size. Readback detects a
failed write rather than treating a transport attempt as success. These
trade-offs are visible in code; owner motives beyond them are unknown. Commits
`8779f1e` and `830908e` record the typed API and vector-bounds/smoke-build work.
The layout uses object bytes and does not provide portable schema migration,
transactional multi-record writes or an application integrity protocol.

[`state_tests.cpp`](../test/state_tests.cpp) checks fixed/eager reads, verified
writes and vector bounds with a fake session. Configure `mfrc522/test` with CMake
and run CTest. [`test_apps`](../test_apps/README.md) is an ESP-IDF compile smoke
check, not evidence that a physical reader/card exchange succeeded.

The embedded component requires `esp_rom` for software-SPI delays and selects
`esp_driver_gpio` explicitly on ESP-IDF 6 and later, where the legacy `driver`
component no longer provides GPIO headers transitively. Earlier IDF versions
keep their original `driver` dependency; that compatibility path is unchanged.
