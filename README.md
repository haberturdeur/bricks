# bricks

A collection of **ESP-IDF/C++ components** and support packages for various projects.

## Components

- **buttons** - Gestures of a group of buttons (clicks, double clicks, holds, chords of several) as bricks events, host-tested, with a GPIO and event-loop side for ESP-IDF.
- **chronicler** - Append-only flash event log with sync/disposal metadata and ESP-IDF test/example apps.
- **disnet** - Low-level transport + routing primitives (including ESP-NOW adapter) for mesh-style communication.
- **emlabcpp** - ESP-IDF wrapper/component packaging for upstream `emlabcpp`.
- **events** - Typed wrapper around ESP-IDF event loop APIs (`esp_event`) for safer C++ event dispatch.
- **exceptions** - Exception helpers for ESP-IDF, including traced exceptions and IDF error-to-exception conversion.
- **glaze** - ESP-IDF wrapper/component packaging for upstream `glaze`.
- **mjaculus** - Jaculus-compatible C++ scripting layer backed by mQuickJS, for ESP-IDF and the host.
- **schwi** - Header-only host-side discrete-event network simulator with trace/log + visualization export.
- **utility** - Shared header-only utilities, including compile-time packed wire-size calculation.

## Documentation

Feature behaviour and rationale live in each component's own `docs/` folder.

| Component | Feature docs |
| --- | --- |
| Buttons | [Gestures of a group of buttons](buttons/docs/README.md) |
| Chantry | [Versioned state repository](chantry/docs/README.md) |
| Chronicler | [Persistent flash log](chronicler/docs/README.md) |
| Disnet | [Transport, routing and packet dispatch](disnet/docs/README.md) |
| Events | [Typed event dispatch](events/docs/README.md) |
| Exceptions | [ESP-IDF exception reporting](exceptions/docs/README.md) |
| MFRC522 | [Typed card storage](mfrc522/docs/README.md) |
| mJaculus | [Script engine](mjaculus/docs/README.md) |
| Schwi | [Simulation, movement, congestion, radio and inspection](schwi/docs/README.md) |
| TET | [Implemented game runtime and build tool](tet/docs/README.md) |
| Utility | [Serialization, wire sizes and type lists](utility/docs/README.md) |
| emlabcpp | [ESP-IDF packaging](emlabcpp/docs/README.md) |
| Glaze | [ESP-IDF packaging](glaze/docs/README.md) |
| magic_enum | [ESP-IDF packaging](magic_enum/docs/README.md) |
| Legacy Disnet | [Earlier network implementation](disnet_old/docs/README.md) |

TET's [interface design](tet/design/README.md) describes proposed behaviour;
its runtime docs distinguish what exists today. `micro_jaculus/` currently has
no implementation files to document.

These initial docs describe the working tree, including work that predates their
creation. Existing source, tests, design notes and git history supply the evidence.
A listed test describes available coverage, not a claim that it was run during
this documentation change. Historical owner motives absent from that evidence
remain unknown.
