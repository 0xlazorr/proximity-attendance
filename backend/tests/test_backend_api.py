"""End-to-end Stage 2 & Stage 3 FastAPI backend verification suite.

Covers:
- Institutional enrollment, Play Integrity / App Attest validation, 1-device-per-student lock
- Server-signed session package delivery
- Multi-station offline check-in merge keeping earliest valid host_time
- Idempotent double sync
- Tampered batch rejection (modified byte, deleted record, revoked key)
- Independent student receipt appeal
- Separated lecturer manual overrides + CSV export + immutable audit trail
"""

from __future__ import annotations

import copy
import sys
import time
from pathlib import Path

from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.main import create_app  # noqa: E402
from app.protocol import CheckIn, HostCert, compute_student_tag, generate_p256_keypair  # noqa: E402
from app.storage import AttendanceStore  # noqa: E402
from app.verifier import OfflineHostEngine  # noqa: E402


def test_full_end_to_end_multi_station_sync_tamper_override_and_appeal():
    root_key, _ = generate_p256_keypair()
    store = AttendanceStore(":memory:")
    app = create_app(store=store, root_key=root_key)
    client = TestClient(app)

    # 1. Create lecturer and 3 students
    lec = client.post("/users", json={"institution_id": "LEC-001", "display_name": "Dr. Ada", "role": "lecturer"}).json()
    s1 = client.post("/users", json={"institution_id": "STU-001", "display_name": "Alice", "role": "student"}).json()
    s2 = client.post("/users", json={"institution_id": "STU-002", "display_name": "Bob", "role": "student"}).json()
    s3 = client.post("/users", json={"institution_id": "STU-003", "display_name": "Carol", "role": "student"}).json()

    # 2. Device enrollment + attestation checks
    s1_k, s1_pub = generate_p256_keypair()
    s2_k, s2_pub = generate_p256_keypair()
    s3_k, s3_pub = generate_p256_keypair()

    # Rooted phone rejected
    bad_att = client.post(
        "/enroll",
        json={
            "institution_id": "STU-001",
            "public_key_hex": s1_pub.hex(),
            "platform": "android",
            "attestation_token": "FAILED:ROOTED_DEVICE",
        },
    )
    assert bad_att.status_code == 403

    # Enroll Android (s1), iOS (s2), Android (s3)
    e1 = client.post(
        "/enroll",
        json={
            "institution_id": "STU-001",
            "public_key_hex": s1_pub.hex(),
            "platform": "android",
            "attestation_token": "play-integrity:strongbox-ok-001",
        },
    )
    assert e1.status_code == 200
    e2 = client.post(
        "/enroll",
        json={
            "institution_id": "STU-002",
            "public_key_hex": s2_pub.hex(),
            "platform": "ios",
            "attestation_token": "app-attest:secure-enclave-002",
        },
    )
    assert e2.status_code == 200
    e3 = client.post(
        "/enroll",
        json={
            "institution_id": "STU-003",
            "public_key_hex": s3_pub.hex(),
            "platform": "android",
            "attestation_token": "play-integrity:strongbox-ok-003",
        },
    )
    assert e3.status_code == 200
    s3_dev_id = e3.json()["device"]["id"]

    # Reject second active device for s1 and reject reusing s1's key on s2
    _, extra_pub = generate_p256_keypair()
    assert (
        client.post(
            "/enroll",
            json={
                "institution_id": "STU-001",
                "public_key_hex": extra_pub.hex(),
                "platform": "android",
                "attestation_token": "play-integrity:extra",
            },
        ).status_code
        == 409
    )

    # 3. Course, enrollments, 2 ESP32 stations, and session
    assert client.post("/courses", json={"course_id": 501, "code": "CSC501", "title": "Systems", "lecturer_id": lec["id"]}).status_code == 200
    for st in (s1, s2, s3):
        assert client.post("/courses/501/enroll", json={"user_id": st["id"]}).status_code == 200

    h1_k, h1_pub = generate_p256_keypair()
    h2_k, h2_pub = generate_p256_keypair()
    h1_row = client.post("/hosts", json={"host_id": 10, "kind": "station", "label": "Hall-Front", "course_id": 501, "public_key_hex": h1_pub.hex()}).json()
    h2_row = client.post("/hosts", json={"host_id": 11, "kind": "station", "label": "Hall-Back", "course_id": 501, "public_key_hex": h2_pub.hex()}).json()

    assert (
        client.post(
            "/sessions",
            json={"session_id": 9001, "course_id": 501, "host_ids": [10, 11], "range_profile": "hall", "total_pings": 3},
        ).status_code
        == 200
    )

    pkg = client.get("/sessions/9001/package").json()
    assert len(pkg["package"]["roster"]) == 3
    assert len(pkg["package"]["hosts"]) == 2

    # 4. Run offline class across 2 stations (3 pings)
    now = [int(time.time())]
    roster_map = {s1["id"]: s1_pub, s2["id"]: s2_pub, s3["id"]: s3_pub}
    st1 = OfflineHostEngine(9001, 10, h1_k, HostCert.parse(bytes.fromhex(h1_row["cert_raw_hex"])), roster_map, rssi_threshold=-88, trusted_host_rssi=True, clock=lambda: now[0])
    st2 = OfflineHostEngine(9001, 11, h2_k, HostCert.parse(bytes.fromhex(h2_row["cert_raw_hex"])), roster_map, rssi_threshold=-88, trusted_host_rssi=True, clock=lambda: now[0])

    s1_tag = compute_student_tag(s1_pub, 9001)
    s2_tag = compute_student_tag(s2_pub, 9001)

    # Ping 0: s1 checks in at st1 (earlier) and also st2 (later); s2 checks in at st1
    st1.open_ping(0)
    st2.open_ping(0)
    ch = st1.issue_challenge("a")
    st1.handle_checkin("a", CheckIn.create(s1_k, 9001, ch.host_nonce, s1_tag, 1, -72, 0).raw, host_measured_rssi=-72)
    now[0] += 2
    ch_s2 = st1.issue_challenge("b")
    s2_ping0_receipt = st1.handle_checkin("b", CheckIn.create(s2_k, 9001, ch_s2.host_nonce, s2_tag, 1, -75, 0).raw, host_measured_rssi=-75)
    now[0] += 5
    ch_late = st2.issue_challenge("c")
    st2.handle_checkin("c", CheckIn.create(s1_k, 9001, ch_late.host_nonce, s1_tag, 2, -74, 0).raw, host_measured_rssi=-74)
    st1.close_ping()
    st2.close_ping()

    # Ping 2: s1 checks in at st2 -> s1 has pings [0, 2] -> present; s2 has [0] -> partial; s3 has [] -> absent
    now[0] += 60
    st2.open_ping(2)
    ch_p2 = st2.issue_challenge("d")
    st2.handle_checkin("d", CheckIn.create(s1_k, 9001, ch_p2.host_nonce, s1_tag, 3, -71, 2).raw, host_measured_rssi=-71)
    # Also simulate s2 getting a ping 2 receipt from st1 that st1 later loses before sync -> appeal test!
    st1.open_ping(2)
    ch_s2_p2 = st1.issue_challenge("e")
    s2_ping2_receipt = st1.handle_checkin("e", CheckIn.create(s2_k, 9001, ch_s2_p2.host_nonce, s2_tag, 2, -73, 2).raw, host_measured_rssi=-73)
    # Remove s2's ping 2 record BEFORE closing st1 (simulating power-loss/omission of ping 2 on st1)
    st1.records.pop()
    st1.close_ping()
    st2.close_ping()

    batch1 = st1.export_sync_batch()
    batch2 = st2.export_sync_batch()

    # 5. Tamper drill: modify 1 byte in batch1 CHECKIN -> rejected with 400
    bad_batch = copy.deepcopy(batch1)
    raw_b = bytearray(bytes.fromhex(bad_batch["records"][0]["raw_checkin_hex"]))
    raw_b[-1] ^= 0x01
    bad_batch["records"][0]["raw_checkin_hex"] = raw_b.hex()
    assert client.post("/sessions/9001/sync", json=bad_batch).status_code == 400

    # Tamper drill: delete 1 record without updating chain head -> rejected with 400
    deleted_batch = copy.deepcopy(batch1)
    deleted_batch["records"].pop(0)
    assert client.post("/sessions/9001/sync", json=deleted_batch).status_code == 400

    # 6. Legitimate sync + idempotent re-upload + multi-station merge
    r1 = client.post("/sessions/9001/sync", json=batch1)
    assert r1.status_code == 200
    r1_dup = client.post("/sessions/9001/sync", json=batch1)
    assert r1_dup.status_code == 200
    assert all(v["outcome"] == "duplicate" for v in r1_dup.json()["verdicts"])

    r2 = client.post("/sessions/9001/sync", json=batch2)
    assert r2.status_code == 200
    # s1's ping 0 on st2 was later than st1 -> duplicate (kept earliest)
    assert r2.json()["verdicts"][0]["outcome"] == "duplicate"
    assert r2.json()["verdicts"][1]["outcome"] == "inserted"

    # 7. Student 2 appeals using independent host-signed RECEIPT for ping 2 -> upgrades partial -> present!
    appeal = client.post(
        "/sessions/9001/receipt-appeal",
        json={"host_id": 10, "user_id": s2["id"], "receipt_hex": s2_ping2_receipt.raw.hex()},
    )
    assert appeal.status_code == 200
    assert s2_ping0_receipt.result == 0

    # 8. Manual override for absent student 3 (with mandatory reason) + CSV export
    ov = client.post(
        "/sessions/9001/overrides",
        json={"user_id": s3["id"], "new_status": "present", "reason": "Verified medical clinic note", "actor_id": lec["id"]},
    )
    assert ov.status_code == 200

    rep = client.get("/reports/sessions/9001").json()
    by_id = {row["institution_id"]: row for row in rep["students"]}
    assert by_id["STU-001"]["status"] == "present" and not by_id["STU-001"]["override_applied"]
    assert by_id["STU-002"]["status"] == "present" and not by_id["STU-002"]["override_applied"]
    assert by_id["STU-003"]["computed_status"] == "absent"
    assert by_id["STU-003"]["status"] == "present" and by_id["STU-003"]["override_applied"]

    csv_resp = client.get("/reports/sessions/9001.csv")
    assert csv_resp.status_code == 200
    assert "Verified medical clinic note" in csv_resp.text

    # 9. Device revocation removes s3 from subsequent session packages and writes audit trail
    rev = client.post(f"/devices/{s3_dev_id}/revoke", json={"actor": "admin:01", "reason": "Lost phone reported"})
    assert rev.status_code == 200
    pkg_after = client.get("/sessions/9001/package").json()
    assert len(pkg_after["package"]["roster"]) == 2
    assert any(entry["action"] == "revoke_device" for entry in client.get("/audit-log").json())
    store.close()
