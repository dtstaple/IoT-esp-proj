#!/usr/bin/env python3
"""MQTT-layer behavioral capture: logs per-device publish behavior to CSV.
Captures both esp32-01 (networked) and stm32-01 (bridged) uniformly at the
application layer. One row per 10s window per device."""

import ssl, time, csv, os, statistics, signal, sys
from collections import defaultdict
import paho.mqtt.client as mqtt

BROKER, PORT = "10.42.0.1", 8883
CERTS = "/home/staple1244/ztgw/certs"
OUT = "/home/staple1244/ztgw/data/mqtt_behavior.csv"
WINDOW_S = 10

FIELDS = [
    "ts", "device", "msg_count", "bytes_total",
    "msg_size_mean", "msg_size_std", "msg_size_max",
    "iat_mean", "iat_std", "rate_per_sec",
    "unique_topics", "val_mean", "val_std",
]

class Win:
    def __init__(self):
        self.times, self.sizes, self.vals = [], [], []
        self.topics = set()

windows = defaultdict(Win)

def device_of(topic):
    # ztgw/<device>/<subtopic>
    parts = topic.split("/")
    return parts[1] if len(parts) > 1 else "unknown"

def on_connect(c, u, f, rc, props=None):
    print(f"[mqtt-cap] connected rc={rc}, subscribing ztgw/#")
    c.subscribe("ztgw/#")

def on_message(c, u, msg):
    dev = device_of(msg.topic)
    w = windows[dev]
    w.times.append(time.time())
    w.sizes.append(len(msg.payload))
    w.topics.add(msg.topic)
    # try to pull a numeric value for value-drift features
    try:
        import json
        d = json.loads(msg.payload.decode(errors="ignore"))
        for k in ("val", "temp_c", "value"):
            if k in d:
                w.vals.append(float(d[k])); break
    except Exception:
        pass

def extract(dev, w, now):
    n = len(w.sizes)
    iats = [b - a for a, b in zip(w.times, w.times[1:])] if n > 1 else []
    return {
        "ts": round(now, 2),
        "device": dev,
        "msg_count": n,
        "bytes_total": sum(w.sizes),
        "msg_size_mean": round(statistics.fmean(w.sizes), 2) if n else 0,
        "msg_size_std": round(statistics.pstdev(w.sizes), 2) if n > 1 else 0,
        "msg_size_max": max(w.sizes) if n else 0,
        "iat_mean": round(statistics.fmean(iats), 3) if iats else 0,
        "iat_std": round(statistics.pstdev(iats), 3) if len(iats) > 1 else 0,
        "rate_per_sec": round(n / WINDOW_S, 3),
        "unique_topics": len(w.topics),
        "val_mean": round(statistics.fmean(w.vals), 3) if w.vals else 0,
        "val_std": round(statistics.pstdev(w.vals), 3) if len(w.vals) > 1 else 0,
    }

def main():
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    new = not os.path.exists(OUT)
    fh = open(OUT, "a", newline="")
    wr = csv.DictWriter(fh, fieldnames=FIELDS)
    if new:
        wr.writeheader(); fh.flush()

    c = mqtt.Client(client_id="mqtt-capture")
    c.tls_set(ca_certs=f"{CERTS}/ca.crt",
              certfile=f"{CERTS}/esp32-01.crt",
              keyfile=f"{CERTS}/esp32-01.key",
              tls_version=ssl.PROTOCOL_TLSv1_2)
    c.tls_insecure_set(True)
    c.on_connect = on_connect
    c.on_message = on_message
    c.connect(BROKER, PORT, keepalive=30)
    c.loop_start()

    def stop(*_):
        fh.close(); print("\n[mqtt-cap] stopped"); sys.exit(0)
    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)

    print(f"[mqtt-cap] window={WINDOW_S}s -> {OUT}")
    known = ["esp32-01", "stm32-01"]
    while True:
        time.sleep(WINDOW_S)
        now = time.time()
        active = set(windows.keys()) | set(known)
        for dev in active:
            row = extract(dev, windows.pop(dev, Win()), now)
            wr.writerow(row)
            print(f"{dev:10s} msgs={row['msg_count']:3d} "
                  f"bytes={row['bytes_total']:5d} rate={row['rate_per_sec']:.2f} "
                  f"iat_std={row['iat_std']:.2f}")
        fh.flush()

if __name__ == "__main__":
    main()
