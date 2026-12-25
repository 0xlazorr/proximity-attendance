"""Cheating drills, failure drills, hash-chain tamper tests, and explicit FSM tests."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.fsm import (  # noqa: E402
    DeviceEnrollmentFSM,
    DeviceState,
    HostSessionFSM,
    HostSessionState,
    InvalidFSMTransitionError,
    StudentHandshakeFSM,
    StudentHandshakeState,
)
from app.protocol import (  # noqa: E402
    CheckIn,
    CheckinFlags,
    HostCert,
    ReceiptResult,
    classify_attendance,
    compute_student_tag,
    generate_p256_keypair,
    verify_hash_chain,
)
from app.verifier import OfflineHostEngine  # noqa: E402


def _make_host(now_ref: list[int], trusted_rssi: bool = False):
    root_k, root_pub = generate_p256_keypair()
    host_k, host_pub = generate_p256_keypair()
    s1_k, s1_pub = generate_p256_keypair()
    s2_k, s2_pub = generate_p256_keypair()
    cert = HostCert.create(root_k, host_id=1, course_id=10, valid_from=1000, valid_to=5000, host_pubkey=host_pub)
    host = OfflineHostEngine(
        session_id=77,
        host_id=1,
        host_key=host_k,
        host_cert=cert,
        roster_pubkeys={1: s1_pub, 2: s2_pub},
        rssi_threshold=-80,
        trusted_host_rssi=trusted_rssi,
        max_slots=2,
        clock=lambda: now_ref[0],
    )
    return root_pub, host_pub, host, (s1_k, s1_pub), (s2_k, s2_pub)


def test_tamper_drills_replay_expiry_badsig_unknown_and_duplicate():
    now = [2000]
    _, host_pub, host, (s1_k, s1_pub), (s2_k, s2_pub) = _make_host(now)
    s1_tag = compute_student_tag(s1_pub, 77)

    # Closed window rejects CHECKIN
    ch_fake_nonce = b"\x11" * 16
    ci_closed = CheckIn.create(s1_k, 77, ch_fake_nonce, s1_tag, 1, -68, 0)
    rc_closed = host.handle_checkin("c0", ci_closed.raw)
    assert rc_closed.result == ReceiptResult.WINDOW_CLOSED and rc_closed.verify(host_pub)

    host.open_ping(0)

    # Valid handshake
    ch1 = host.issue_challenge("c1")
    ci1 = CheckIn.create(s1_k, 77, ch1.host_nonce, s1_tag, 1, -68, 0)
    rc1 = host.handle_checkin("c1", ci1.raw)
    assert rc1.result == ReceiptResult.OK and rc1.verify(host_pub)

    # Replay of exact same CHECKIN fails with EXPIRED (one-shot nonce consumed)
    rc_replay = host.handle_checkin("c1", ci1.raw)
    assert rc_replay.result == ReceiptResult.EXPIRED

    # Delay > 20s fails with EXPIRED
    ch_exp = host.issue_challenge("c2")
    now[0] += 21
    ci_exp = CheckIn.create(s2_k, 77, ch_exp.host_nonce, compute_student_tag(s2_pub, 77), 1, -72, 0)
    rc_exp = host.handle_checkin("c2", ci_exp.raw)
    assert rc_exp.result == ReceiptResult.EXPIRED

    # Unknown student tag returns UNKNOWN
    unknown_k, unknown_pub = generate_p256_keypair()
    ch_unk = host.issue_challenge("c3")
    ci_unk = CheckIn.create(unknown_k, 77, ch_unk.host_nonce, compute_student_tag(unknown_pub, 77), 1, -65, 0)
    rc_unk = host.handle_checkin("c3", ci_unk.raw)
    assert rc_unk.result == ReceiptResult.UNKNOWN

    # Wrong signing key (s2 signs with s1's tag) returns BAD_SIG
    ch_bad = host.issue_challenge("c4")
    ci_bad = CheckIn.create(s2_k, 77, ch_bad.host_nonce, s1_tag, 2, -68, 0)
    rc_bad = host.handle_checkin("c4", ci_bad.raw)
    assert rc_bad.result == ReceiptResult.BAD_SIG

    # Idempotent retry on new connection returns OK_DUPLICATE with original host_time
    ch_dup = host.issue_challenge("c5")
    ci_dup = CheckIn.create(s1_k, 77, ch_dup.host_nonce, s1_tag, 2, -68, 0)
    rc_dup = host.handle_checkin("c5", ci_dup.raw)
    assert rc_dup.result == ReceiptResult.OK_DUPLICATE
    assert rc_dup.host_time == rc1.host_time
    assert len(host.records) == 1


def test_counter_regression_trusted_low_rssi_and_log_deletion_detection():
    now = [2000]
    _, _, host, (s1_k, s1_pub), (s2_k, s2_pub) = _make_host(now, trusted_rssi=True)
    s1_tag = compute_student_tag(s1_pub, 77)
    s2_tag = compute_student_tag(s2_pub, 77)

    host.open_ping(0)
    ch1 = host.issue_challenge("c1")
    ci1 = CheckIn.create(s1_k, 77, ch1.host_nonce, s1_tag, 10, -65, 0)
    assert host.handle_checkin("c1", ci1.raw, host_measured_rssi=-70).result == ReceiptResult.OK

    ch2 = host.issue_challenge("c2")
    ci2 = CheckIn.create(s2_k, 77, ch2.host_nonce, s2_tag, 1, -65, 0)
    # Corridor attack: student lies about rssi=-65, but ESP32 station measures -91 dBm!
    assert host.handle_checkin("c2", ci2.raw, host_measured_rssi=-91).result == ReceiptResult.OK
    assert host.records[1].flags & CheckinFlags.LOW_RSSI
    assert host.records[1].flags & CheckinFlags.STATION_RSSI_TRUSTED
    assert host.records[1].effective_rssi == -91
    host.close_ping()

    # Ping 1: counter regression for student 1 (device_counter=5 <= 10)
    host.open_ping(1)
    ch3 = host.issue_challenge("c3")
    ci3 = CheckIn.create(s1_k, 77, ch3.host_nonce, s1_tag, 5, -66, 1)
    assert host.handle_checkin("c3", ci3.raw, host_measured_rssi=-68).result == ReceiptResult.OK
    assert host.records[2].flags & CheckinFlags.COUNTER_REGRESSION
    host.close_ping()

    ok, _, _ = verify_hash_chain(host.records)
    assert ok

    # Delete middle record -> hash chain verification catches tampering immediately
    tampered = [host.records[0], host.records[2]]
    ok_t, _, _ = verify_hash_chain(tampered)
    assert not ok_t


def test_explicit_fsms_and_attendance_classification():
    # HostSessionFSM
    hfsm = HostSessionFSM()
    with pytest.raises(InvalidFSMTransitionError):
        hfsm.close_window()
    hfsm.open_window(0)
    with pytest.raises(InvalidFSMTransitionError):
        hfsm.finalize()
    hfsm.close_window()
    hfsm.finalize()
    hfsm.mark_synced()
    assert hfsm.state == HostSessionState.SYNCED

    # StudentHandshakeFSM retry backoff & terminal limit
    sfsm = StudentHandshakeFSM(max_retries=2)
    sfsm.transition(StudentHandshakeState.SCANNING)
    sfsm.fail_retryable("status 133")
    assert sfsm.backoff_seconds() == 2
    sfsm.transition(StudentHandshakeState.SCANNING)
    sfsm.fail_retryable("busy")
    assert sfsm.backoff_seconds() == 4
    sfsm.transition(StudentHandshakeState.SCANNING)
    sfsm.fail_retryable("still busy")
    assert sfsm.state == StudentHandshakeState.FAILED_TERMINAL
    sfsm.reset()
    assert sfsm.state == StudentHandshakeState.IDLE

    # DeviceEnrollmentFSM
    dfsm = DeviceEnrollmentFSM()
    dfsm.transition(DeviceState.ACTIVE)
    dfsm.transition(DeviceState.REVOKED)
    with pytest.raises(InvalidFSMTransitionError):
        dfsm.transition(DeviceState.ACTIVE)

    # Multi-ping rules
    assert classify_attendance([0, 2], [0, 0], total_pings=3) == "present"
    assert classify_attendance([0, 1], [0, 0], total_pings=3) == "present"
    assert classify_attendance([1], [0], total_pings=3) == "partial"
    assert classify_attendance([], [], total_pings=3) == "absent"
    assert classify_attendance([0, 1, 2], [0, CheckinFlags.LOW_RSSI, 0], total_pings=3) == "review"
