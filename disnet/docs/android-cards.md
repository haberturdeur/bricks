# Android raw NFC cards

The standalone
[Bricks Cards app](../android/README.md) implements Android MifareUltralight
page access; it does not interpret the bytes as NDEF, application records, mesh
packets, or the MFRC522 typed-state schema. It does not yet include mesh transports.

## Card operation

`NfcCard` uses `MifareUltralight.get(Tag)`, connects, reads with `readPages`, writes
with `writePage`, and closes on completion or screen departure. It uses foreground
reader mode with NFC-A and skip-NDEF-check flags, so application data is not
interpreted through Android's NDEF dispatch. I/O runs on one worker thread with
one active operation and a two-second technology timeout. The reader is disabled
on pause; pending writes are cancelled and late results ignored.

`CardAccess` limits this first release to user pages **4–15**, 48 bytes, using
four-byte writes and 16-byte reads. This is the common user-memory window of basic
Ultralight cards and compatible larger tags. UID/manufacturer, static lock and
capability bytes at pages 0–3, and larger-tag configuration/dynamic-lock/password
pages are never written. Larger card capacity is deliberately not inferred from
an ambiguous technology name. Expanded capacity needs explicit tag identification
and layout tests. Unsupported tags/phone technology combinations are reported as
errors. The app does not authenticate password-protected cards, format tags,
change keys, emulate a card, or make cards permanently read-only.

The main screen reads on a tap, shows the UID and raw hex, and allows editing the
48-byte user-memory window. Review write shows the exact bytes and selected UID;
Arm write prepares a single attempt on the next tap. The attempt checks the UID
and rereads the entire window against the original snapshot before writing. Wrong
cards and changed contents cause no writes and require a new read. Only changed
pages are written; each is read back immediately, followed by a full-window check.
A lost card or failed readback is reported as an incomplete write with the number
of changed pages already verified. Multi-page writes are not atomic and the app
does not claim rollback. An attempt is consumed even when it fails; it cannot be
silently replayed. Cancel or leaving the screen clears an armed request.

UID matching prevents accidental selection mistakes, not cloning or authentication.
Writing raw user memory can replace existing card application data or NDEF content.
No MFRC522 application metadata is automatically added.

## Code and validation

- `android/app/src/main/java/org/bricks/cards/CardAccess.java`: portable raw-page
  read, strict hex parsing, snapshot-bound write plan and readback verification.
- `NfcCard.java`: Android technology adapter and connection lifetime.
- `MainActivity.java`: read/edit/review/arm workflow and foreground lifecycle.
- `android/app/src/androidTest/java/org/bricks/cards/CardTest.java`: deterministic
  card double exercises writes, UID/content mismatch, partial failure, readback
  mismatch, copied snapshots, validation and app startup on an emulator.

Emulator tests use a card double; they do not prove RF or physical card
writes. Real card checks require presenting a writable compatible card to the
phone. NFC is optional in the manifest so emulator/no-NFC devices can launch and
show an unavailable state. There is no network permission or card-data persistence.

Android documents MifareUltralight as optional device support; availability must
be checked for each tag/phone. See [Android advanced NFC](https://developer.android.com/develop/connectivity/nfc/advanced-nfc)
and [TagTechnology](https://developer.android.com/reference/android/nfc/tech/TagTechnology).
Version 0.1.0 is a separate native card utility; the browser library and mesh wire
versions are unchanged.

## Validation on 2026-12-06

The debug app and instrumentation APK build with JDK 21, AGP 9.2.1, Gradle 9.4.1
and Android SDK 36. Android lint passes with no errors; remaining warnings concern
localization, application icon/backup metadata and newer toolchain versions.
All six instrumentation tests pass first on the API 34 emulator, then on the
connected Moto G 5G. They include actual Activity startup and pause cancellation,
with an in-memory card for RF-independent write/error scenarios. The API 36
emulator failed to become usable; API 34 booted slowly and showed unrelated
System UI/Google services ANRs under load. This limits UI-performance conclusions,
but the instrumentation run completed successfully. The phone advertises NFC
support, and the app was installed and opened for a physical card tap. No physical
card read or write is claimed until a card is presented and the result observed.
