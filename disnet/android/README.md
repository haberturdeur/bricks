# Bricks Cards for Android

Raw NFC card reader/writer using four-byte MIFARE Ultralight user pages. No application
application protocol is used. See the [feature contract](../docs/android-cards.md)
for supported pages, write verification and lifecycle behavior.

Build with JDK 21 and an Android SDK containing platform 36:

```sh
./gradlew assembleDebug assembleDebugAndroidTest
```

Run from this directory. Set ANDROID_HOME or local.properties for your SDK.
The debug APK is `app/build/outputs/apk/debug/app-debug.apk`.

Use an emulator first, explicitly selecting its serial:

```sh
adb -s emulator-5556 install -r app/build/outputs/apk/debug/app-debug.apk
adb -s emulator-5556 install -r app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk
adb -s emulator-5556 shell am instrument -w org.bricks.cards.test/android.test.InstrumentationTestRunner
```

Tests use an in-memory card to exercise read/write failures and validation; they
are not hardware NFC emulation. Then install the debug app on the chosen phone
and launch `org.bricks.cards/.MainActivity`. Enable NFC, tap a compatible writable
card to read, edit 48 raw bytes, select Review write and Arm write, and tap the
same card again. Success requires readback verification. Pages outside 4–15 are
not editable in this version. Never assume a failed multi-page write changed nothing.

Validated: six instrumentation tests passed on API 34 emulator and Moto G 5G;
build and lint passed. Physical card read/write verification requires a card tap.
