"""Binary stdio bridge for a currently held benchd console path. No explicit reset or flashing; opening a port can still affect control lines."""
import os
import serial
import sys
import threading

port = serial.Serial()
port.port = sys.argv[1]
port.baudrate = 115200
port.timeout = 0.1
port.write_timeout = 2
port.dtr = True
port.rts = False
port.open()


def receive():
    try:
        while port.is_open:
            data = port.read(4096)
            if data:
                sys.stdout.buffer.write(data)
                sys.stdout.buffer.flush()
    except (serial.SerialException, OSError):
        os._exit(2)


threading.Thread(target=receive, daemon=True).start()
try:
    while True:
        data = os.read(0, 514)
        if not data:
            break
        port.write(data)
finally:
    port.close()
