"""Stage 3 Phase P7 5-Phone Room RSSI Calibration Analyzer.

Computes per-distance median and interquartile range (IQR), compares empty vs occupied
room attenuation, and selects the narrowest connect threshold T (with T - 5 dB hysteresis)
achieving >= 95% seated inside-room pass rate while maximizing corridor/adjacent-room rejection.
"""

from __future__ import annotations

import argparse
import csv
import json
import statistics
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Sequence


@dataclass(frozen=True)
class CalibrationSample:
    phone_id: str
    zone: str  # "inside" or "outside" (corridor / next room)
    distance_m: float
    occupied: bool
    carry_mode: str  # "hand" or "pocket"
    rssi_dbm: int


def percentile(sorted_vals: Sequence[float], pct: float) -> float:
    if not sorted_vals:
        raise ValueError("Cannot compute percentile of empty sequence")
    if len(sorted_vals) == 1:
        return float(sorted_vals[0])
    pos = (len(sorted_vals) - 1) * (pct / 100.0)
    lo = int(pos)
    hi = min(len(sorted_vals) - 1, lo + 1)
    frac = pos - lo
    return float(sorted_vals[lo] + frac * (sorted_vals[hi] - sorted_vals[lo]))


def compute_window_medians(samples: Sequence[int], window: int = 7) -> List[float]:
    if not samples:
        return []
    w = max(1, min(window, len(samples)))
    return [float(statistics.median(samples[i : i + w])) for i in range(0, len(samples) - w + 1)]


def recommend_threshold(
    samples: Iterable[CalibrationSample],
    target_inside_pass_rate: float = 0.95,
    hysteresis_db: int = 5,
    window: int = 7,
) -> Dict[str, object]:
    by_group: Dict[tuple[str, str, float, bool, str], List[int]] = {}
    for s in samples:
        key = (s.phone_id, s.zone.lower(), s.distance_m, s.occupied, s.carry_mode.lower())
        by_group.setdefault(key, []).append(s.rssi_dbm)

    inside_medians: List[float] = []
    outside_medians: List[float] = []
    distance_stats: Dict[str, Dict[str, float]] = {}

    by_distance: Dict[tuple[str, float, bool], List[int]] = {}
    for (phone, zone, dist, occ, carry), vals in by_group.items():
        meds = compute_window_medians(vals, window=window)
        if zone == "inside":
            inside_medians.extend(meds)
        else:
            outside_medians.extend(meds)
        by_distance.setdefault((zone, dist, occ), []).extend(vals)

    if not inside_medians:
        raise ValueError("Calibration dataset must include at least one 'inside' zone measurement")

    for (zone, dist, occ), vals in sorted(by_distance.items()):
        sv = sorted(vals)
        q25 = percentile(sv, 25)
        q75 = percentile(sv, 75)
        label = f"{zone}_{dist:.1f}m_{'occupied' if occ else 'empty'}"
        distance_stats[label] = {
            "count": len(sv),
            "median_dbm": round(float(statistics.median(sv)), 2),
            "iqr_db": round(q75 - q25, 2),
            "p05_dbm": round(percentile(sv, 5), 2),
            "p95_dbm": round(percentile(sv, 95), 2),
        }

    # Pick the highest (narrowest/strictest) integer dBm threshold achieving >= target_inside_pass_rate
    chosen = -95
    best_outside_reject = -1.0
    for thresh in range(-50, -101, -1):
        inside_pass = sum(1 for m in inside_medians if m >= thresh) / len(inside_medians)
        if inside_pass >= target_inside_pass_rate:
            outside_reject = (
                sum(1 for m in outside_medians if m < thresh) / len(outside_medians)
                if outside_medians
                else 1.0
            )
            chosen = thresh
            best_outside_reject = outside_reject
            break

    inside_pass_final = sum(1 for m in inside_medians if m >= chosen) / len(inside_medians)
    outside_reject_final = (
        sum(1 for m in outside_medians if m < chosen) / len(outside_medians)
        if outside_medians
        else 1.0
    )

    if chosen >= -68:
        profile = "tight"
    elif chosen >= -82:
        profile = "classroom"
    else:
        profile = "hall"

    return {
        "recommended_profile": profile,
        "connect_threshold_dbm": chosen,
        "drop_threshold_dbm": chosen - hysteresis_db,
        "hysteresis_db": hysteresis_db,
        "inside_pass_rate": round(inside_pass_final, 4),
        "outside_reject_rate": round(outside_reject_final if best_outside_reject >= 0 else outside_reject_final, 4),
        "distance_summary": distance_stats,
    }


def load_csv(path: Path) -> List[CalibrationSample]:
    samples: List[CalibrationSample] = []
    with path.open("r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            samples.append(
                CalibrationSample(
                    phone_id=row["phone_id"].strip(),
                    zone=row["zone"].strip().lower(),
                    distance_m=float(row["distance_m"]),
                    occupied=row["occupied"].strip().lower() in ("1", "true", "yes"),
                    carry_mode=row.get("carry_mode", "hand").strip().lower(),
                    rssi_dbm=int(row["rssi_dbm"]),
                )
            )
    return samples


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Analyze 5-phone BLE RSSI room calibration CSV")
    parser.add_argument("csv_path", type=Path, help="Path to CSV with phone_id,zone,distance_m,occupied,carry_mode,rssi_dbm")
    parser.add_argument("--target-pass", type=float, default=0.95)
    args = parser.parse_args(argv)

    samples = load_csv(args.csv_path)
    result = recommend_threshold(samples, target_inside_pass_rate=args.target_pass)
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
