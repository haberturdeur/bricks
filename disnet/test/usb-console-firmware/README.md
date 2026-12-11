# USB console bench fixture

This standalone ESP-IDF app exercises StreamLink console mode and Mesh over the
ESP32-C3 native USB Serial/JTAG port. It emits ESP_LOGI diagnostics through
ConsoleWriter and echoes received application data. It enables no radio and writes
no application storage.
See the [console feature](../../docs/console-sharing.md) for behavior and bench evidence.

Build using an activated ESP-IDF environment (validated with v6.1):

```sh
idf.py -C disnet/test/usb-console-firmware -B /tmp/disnet-usb-bench-build \
  -D SDKCONFIG=/tmp/disnet-usb-bench-sdkconfig build
```

Before accessing hardware, claim an ESP32-C3 through benchd and use only the console
path from the current lease. Installing this fixture requires authorization to
flash the shared board. Back up the entire existing application partition first,
verify its address/size from the actual partition table, and retain that backup
until restoration is verified. Flash **only** the fixture application at the verified app offset; do not use the
build's default full-image flash command, which would replace the partition table.
Never erase the whole flash for this test.

After an authorized flash, call benchd wait_ready and run:

```sh
node disnet/test/usb-console-firmware/check.mjs \
  "$PYTHON_WITH_PYSERIAL" "$LAB_DUT_CONSOLE"
```

The Python bridge uses the supplied leased serial path; it does not discover other
ports. It asserts DTR and deasserts RTS. Port-control behavior still depends on the
host/board. The Node runner uses the actual browser codec/client but substitutes a
serial bridge for browser APIs. It checks ordinary logs, malformed-frame recovery,
100 full-sized escaped-payload echoes, framed ESP logs, heartbeat liveness, timeout
to plain logging and re-admission without reboot. It does not exercise Chrome
permissions, WebUSB claiming, Android, BLE or simultaneous OpenOCD/JTAG.

Restore the original backed-up application after testing, verify the restored bytes,
call wait_ready, confirm it runs normally, and release the lease. A lease is not a
persistent hardware name: reacquire it if it expires before accessing the board again.
