"""Stage 3 Phase P9 Fake-Student Hall Concurrency & Capacity Load Simulator.

Models N students (e.g., 300 in a lecture hall) checking in across K ESP32 stations
with S concurrent BLE slots each, 0-10s random initial stagger, 2/4/8s exponential
retry backoff + jitter on busy/GATT-133 failure, and computes p50/p95 time-to-receipt
and ping-window completion rate against Section 16 pilot targets.
"""

from __future__ import annotations

import argparse
import heapq
import json
import random
from dataclasses import dataclass
from typing import Dict, List


@dataclass(frozen=True)
class LoadConfig:
    students: int = 300
    stations: int = 3
    slots_per_station: int = 3
    window_seconds: float = 450.0
    stagger_max_seconds: float = 10.0
    min_handshake_sec: float = 0.6
    max_handshake_sec: float = 2.4
    gatt_133_drop_prob: float = 0.08
    max_retries: int = 5
    seed: int = 20261208


def simulate_hall_ping(cfg: LoadConfig) -> Dict[str, object]:
    rng = random.Random(cfg.seed)
    total_slots = cfg.stations * cfg.slots_per_station
    if total_slots < 1:
        raise ValueError("stations * slots_per_station must be >= 1")

    # Track when each BLE slot across K stations becomes free
    station_slots: List[List[float]] = [[0.0] * cfg.slots_per_station for _ in range(cfg.stations)]

    # Event queue: (attempt_time, student_id, backoff_step, link_errors, preferred_station)
    events: List[tuple[float, int, int, int, int]] = []
    for sid in range(cfg.students):
        start_t = rng.uniform(0.0, cfg.stagger_max_seconds)
        station_idx = sid % cfg.stations
        heapq.heappush(events, (start_t, sid, 0, 0, station_idx))

    receipt_times: List[float] = []
    retries_total = 0
    busy_events = 0
    gatt_133_events = 0
    failed_students = 0

    while events:
        t, sid, backoff_step, link_errors, st_idx = heapq.heappop(events)
        if t > cfg.window_seconds:
            failed_students += 1
            continue

        # Find an immediately free slot on preferred station (or fallback station if multi-station overlap)
        chosen_station = None
        chosen_slot = None
        for offset in range(cfg.stations):
            cand_st = (st_idx + offset) % cfg.stations
            for slot_i, free_at in enumerate(station_slots[cand_st]):
                if free_at <= t:
                    chosen_station = cand_st
                    chosen_slot = slot_i
                    break
            if chosen_station is not None:
                break

        if chosen_station is None:
            busy_events += 1
            # Host advertises busy flag: back off 2/4/8s + jitter and retry while ping window remains open
            next_step = min(3, backoff_step + 1)
            backoff = min(8.0, float(2 ** next_step)) + rng.uniform(0.2, 2.0)
            retries_total += 1
            heapq.heappush(events, (t + backoff, sid, next_step, link_errors, st_idx))
            continue

        # Occupy slot for handshake duration
        duration = rng.uniform(cfg.min_handshake_sec, cfg.max_handshake_sec)
        if rng.random() < cfg.gatt_133_drop_prob:
            gatt_133_events += 1
            station_slots[chosen_station][chosen_slot] = t + min(duration, 0.5)
            if link_errors + 1 > cfg.max_retries:
                failed_students += 1
                continue
            next_step = min(3, backoff_step + 1)
            backoff = min(8.0, float(2 ** next_step)) + rng.uniform(0.2, 1.5)
            retries_total += 1
            heapq.heappush(events, (t + 0.5 + backoff, sid, next_step, link_errors + 1, st_idx))
            continue

        finish_t = t + duration
        station_slots[chosen_station][chosen_slot] = finish_t
        if finish_t <= cfg.window_seconds:
            receipt_times.append(finish_t)
        else:
            failed_students += 1

    receipt_times.sort()
    success_count = len(receipt_times)
    success_rate = success_count / cfg.students if cfg.students else 1.0

    def pct(vals: List[float], p: float) -> float:
        if not vals:
            return 0.0
        idx = min(len(vals) - 1, int(round((p / 100.0) * (len(vals) - 1))))
        return round(vals[idx], 3)

    theoretical_min_sec = round((cfg.students * ((cfg.min_handshake_sec + cfg.max_handshake_sec) / 2.0)) / total_slots, 2)
    recommended_window_sec = round(theoretical_min_sec * 3.0, 1)

    return {
        "students": cfg.students,
        "stations": cfg.stations,
        "slots_per_station": cfg.slots_per_station,
        "total_slots": total_slots,
        "window_seconds": cfg.window_seconds,
        "theoretical_min_seconds": theoretical_min_sec,
        "recommended_window_seconds": recommended_window_sec,
        "succeeded": success_count,
        "failed": failed_students,
        "success_rate": round(success_rate, 4),
        "p50_completion_sec": pct(receipt_times, 50),
        "p95_completion_sec": pct(receipt_times, 95),
        "max_completion_sec": round(receipt_times[-1], 3) if receipt_times else 0.0,
        "busy_events": busy_events,
        "gatt_133_events": gatt_133_events,
        "retries_total": retries_total,
        "meets_pilot_success_target": success_rate >= 0.98,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Simulate large-hall BLE check-in concurrency")
    parser.add_argument("--students", type=int, default=300)
    parser.add_argument("--stations", type=int, default=3)
    parser.add_argument("--slots", type=int, default=3)
    parser.add_argument("--window", type=float, default=450.0)
    parser.add_argument("--seed", type=int, default=20261208)
    args = parser.parse_args(argv)

    cfg = LoadConfig(
        students=args.students,
        stations=args.stations,
        slots_per_station=args.slots,
        window_seconds=args.window,
        seed=args.seed,
    )
    print(json.dumps(simulate_hall_ping(cfg), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
