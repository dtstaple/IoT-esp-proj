#!/usr/bin/env python3
"""Raw-byte UART scanner: listens on a port at several bauds and hex-dumps
everything received. Opens with DTR/RTS deasserted and no flow control.

Usage: uart_baud_scan.py [port] [seconds_per_baud]
"""
import sys
import time

import serial

PORT = sys.argv[1] if len(sys.argv) > 1 else "/dev/ttyUSB0"
DWELL = float(sys.argv[2]) if len(sys.argv) > 2 else 15.0
BAUDS = [115200, 57600, 38400, 19200, 9600]


def hexdump(data, width=16):
    for off in range(0, len(data), width):
        chunk = data[off:off + width]
        hx = " ".join(f"{b:02x}" for b in chunk)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        print(f"    {off:06x}  {hx:<{width * 3}} {asc}")


def open_port(baud):
    # Construct unopened so DTR/RTS are set *before* open() touches the lines.
    s = serial.Serial()
    s.port = PORT
    s.baudrate = baud
    s.bytesize = serial.EIGHTBITS
    s.parity = serial.PARITY_NONE
    s.stopbits = serial.STOPBITS_ONE
    s.xonxoff = False
    s.rtscts = False
    s.dsrdtr = False
    s.timeout = 0.1
    s.dtr = False
    s.rts = False
    s.open()
    return s


def scan(baud):
    with open_port(baud) as s:
        s.reset_input_buffer()
        print(f"\n=== {baud} baud, {DWELL:.0f}s  "
              f"(CTS={s.cts} DSR={s.dsr} CD={s.cd} RI={s.ri}) ===")
        buf = bytearray()
        t0 = time.monotonic()
        while time.monotonic() - t0 < DWELL:
            chunk = s.read(256)
            if chunk:
                print(f"  +{time.monotonic() - t0:6.2f}s  {len(chunk)} bytes")
                hexdump(chunk)
                buf += chunk
        if not buf:
            print("  (no bytes)")
        else:
            printable = sum(32 <= b < 127 or b in (10, 13) for b in buf)
            print(f"  total {len(buf)} bytes, {100 * printable / len(buf):.0f}% printable"
                  f", contains '{{': {b'{' in buf}")
        return len(buf)


if __name__ == "__main__":
    results = {b: scan(b) for b in BAUDS}
    print("\nSummary:", ", ".join(f"{b}={n}B" for b, n in results.items()))
