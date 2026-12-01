#!/usr/bin/env python3
"""STM32 UART->MQTT bridge, with a command socket so the orchestrator can
switch the STM32's compromise mode (N/R/D/B) over UART."""

import json, ssl, time, sys, threading, socket
import serial
import paho.mqtt.client as mqtt

PORT, BAUD = "/dev/ttyUSB0", 115200
BROKER, MQTT_PORT = "10.42.0.1", 8883
CERTS = "/home/staple1244/ztgw/certs"
DEVICE = "stm32-01"
CMD_SOCK = "/tmp/stm32_cmd.sock"   # orchestrator writes a mode byte here

ser = serial.Serial(PORT, BAUD, timeout=1)
ser_lock = threading.Lock()

client = mqtt.Client(client_id=DEVICE)
client.tls_set(ca_certs=f"{CERTS}/ca.crt",
               certfile=f"{CERTS}/stm32-01.crt",
               keyfile=f"{CERTS}/stm32-01.key",
               tls_version=ssl.PROTOCOL_TLSv1_2)
client.tls_insecure_set(True)

def cmd_server():
    import os
    if os.path.exists(CMD_SOCK): os.remove(CMD_SOCK)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    srv.bind(CMD_SOCK)
    os.chmod(CMD_SOCK, 0o777)
    print(f"[bridge] command socket at {CMD_SOCK}")
    while True:
        data, _ = srv.recvfrom(8)
        b = data[:1]
        if b in (b'N', b'R', b'D', b'B'):
            with ser_lock:
                ser.write(b)
            print(f"[bridge] -> STM32 mode {b.decode()}")

def main():
    client.connect(BROKER, MQTT_PORT, keepalive=30)
    client.loop_start()
    client.publish(f"ztgw/{DEVICE}/status", "online", retain=True)
    print(f"[bridge] reading {PORT}, publishing as {DEVICE}")
    threading.Thread(target=cmd_server, daemon=True).start()

    while True:
        with ser_lock:
            raw = ser.readline().decode(errors="ignore").strip()
        if not raw:
            continue
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            continue
        client.publish(f"ztgw/{DEVICE}/telemetry", json.dumps(data))

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[bridge] stopped"); sys.exit(0)
