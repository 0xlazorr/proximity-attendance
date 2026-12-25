"""Automated tests for Stage 1 dev PKI, Stage 3 RSSI calibrator, and 300-student load simulator."""

from __future__ import annotations

import os
import stat
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[2]
TOOLS_DIR = ROOT_DIR / "tools"
BACKEND_DIR = ROOT_DIR / "backend"
for p in (str(TOOLS_DIR), str(BACKEND_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from app.protocol import HostCert  # noqa: E402
from calibrate_rssi import CalibrationSample, recommend_threshold  # noqa: E402
from dev_pki import generate_dev_bundle  # noqa: E402
from load_simulator import LoadConfig, simulate_hall_ping  # noqa: E402


def test_dev_pki_bundle_and_key_permissions(tmp_path: Path):
    bundle = generate_dev_bundle(tmp_path / "dev", session_id=42, course_id=7, host_id=1, student_count=3)
    assert len(bundle["roster"]) == 3
    cert = HostCert.parse(bytes.fromhex(bundle["host_cert_hex"]))
    assert cert.verify(bytes.fromhex(bundle["root_pubkey_hex"]))
    mode = stat.S_IMODE(os.stat(tmp_path / "dev" / "dev_root.key").st_mode)
    assert mode == 0o600


def test_5_phone_room_calibration_separates_room_from_corridor():
    samples = []
    # 5 phones inside seated classroom (-66 to -78 dBm) vs corridor (-86 to -95 dBm)
    for phone_i in range(5):
        pid = f"phone_{phone_i}"
        for idx in range(20):
            rssi_in = -72 - (phone_i % 3) * 2 - (idx % 3)
            samples.append(CalibrationSample(pid, "inside", 10.0, True, "pocket", rssi_in))
            rssi_out = -89 - (phone_i % 3) - (idx % 4)
            samples.append(CalibrationSample(pid, "outside", 12.0, True, "hand", rssi_out))

    rec = recommend_threshold(samples, target_inside_pass_rate=0.95)
    assert rec["recommended_profile"] == "classroom"
    assert -80 <= rec["connect_threshold_dbm"] <= -74
    assert rec["drop_threshold_dbm"] == rec["connect_threshold_dbm"] - 5
    assert rec["inside_pass_rate"] >= 0.95
    assert rec["outside_reject_rate"] == 1.0


def test_300_student_hall_load_meets_pilot_targets():
    result = simulate_hall_ping(LoadConfig(students=300, stations=3, slots_per_station=3, window_seconds=450.0))
    assert result["meets_pilot_success_target"] is True
    assert result["success_rate"] >= 0.98
    assert result["succeeded"] >= 294
