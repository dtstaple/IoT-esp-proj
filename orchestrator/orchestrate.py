#!/usr/bin/env python3
"""Attack-campaign orchestrator for the ztgw testbed.

Runs attacks from the sibling ``attacks`` module against our own devices on a
randomized schedule, labeling each run in data/labels.csv so the anomaly
detector has ground-truth to train/evaluate against.
"""

import csv
import os
import random
import sys
import time
import traceback
from datetime import datetime

import attacks

LABELS_CSV = "/home/staple1244/ztgw/data/labels.csv"

# Randomized timing (seconds)
GAP_MIN, GAP_MAX = 25 * 60, 35 * 60      # "normal" gap between attacks
ATTACK_MIN, ATTACK_MAX = 120, 240        # how long each attack runs

INTENSITIES = ["low", "med", "high"]

CSV_HEADER = [
    "label", "device", "category", "intensity",
    "start", "end", "start_iso", "end_iso",
]


def coverage_queue():
    """Yield attack names so every type runs once before any repeats."""
    names = list(attacks.CATALOG.keys())
    queue = []
    while True:
        if not queue:
            queue = names[:]
            random.shuffle(queue)
        yield queue.pop()


def log_attack(name, device, category, intensity, start, end):
    """Append one labeled row, writing a header if the file is new."""
    new_file = not os.path.exists(LABELS_CSV)
    os.makedirs(os.path.dirname(LABELS_CSV), exist_ok=True)
    with open(LABELS_CSV, "a", newline="") as f:
        writer = csv.writer(f)
        if new_file:
            writer.writerow(CSV_HEADER)
        writer.writerow([
            name, device, category, intensity,
            round(start, 1), round(end, 1),
            datetime.fromtimestamp(start).isoformat(timespec="seconds"),
            datetime.fromtimestamp(end).isoformat(timespec="seconds"),
        ])


def main():
    queue = coverage_queue()
    print("[orchestrator] campaign started")

    while True:
        gap = random.randint(GAP_MIN, GAP_MAX)
        print(f"[gap] normal traffic for {gap}s ({gap // 60}m{gap % 60:02d}s)")
        time.sleep(gap)

        name = next(queue)
        func, device, category, needs_sudo = attacks.CATALOG[name]
        duration = random.randint(ATTACK_MIN, ATTACK_MAX)
        intensity = random.choice(INTENSITIES)

        print(f"[attack] {name} -> device={device} category={category} "
              f"duration={duration}s intensity={intensity}"
              f"{' (sudo)' if needs_sudo else ''}")

        start = time.time()
        try:
            func(duration)
        except Exception as exc:
            print(f"[error] attack {name} failed: {exc}")
            traceback.print_exc()
        end = time.time()

        log_attack(name, device, category, intensity, start, end)
        print(f"[logged] {name} {round(start, 1)}..{round(end, 1)} -> {LABELS_CSV}")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[orchestrator] stopped")
        sys.exit(0)
