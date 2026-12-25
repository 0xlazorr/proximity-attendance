"""Golden test-vector verification and C/Python cross-language parity tests."""

from __future__ import annotations

import ctypes
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT_DIR = Path(__file__).resolve().parents[2]
BACKEND_DIR = ROOT_DIR / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.protocol import (  # noqa: E402
    GENESIS_HASH,
    Challenge,
    CheckIn,
    HostCert,
    LogRecord,
    ProtocolError,
    Receipt,
    compute_log_hash,
    compute_student_tag,
    verify_chain_head,
    verify_hash_chain,
)


def _load_vectors() -> dict:
    vec_path = ROOT_DIR / "spec" / "test-vectors.json"
    return json.loads(vec_path.read_text(encoding="utf-8"))


def test_python_matches_golden_spec_vectors():
    vec = _load_vectors()
    session_id = vec["session"]["session_id"]
    root_pub = bytes.fromhex(vec["keys"]["root_pubkey_hex"])
    host_pub = bytes.fromhex(vec["keys"]["host_pubkey_hex"])
    s1_pub = bytes.fromhex(vec["keys"]["student1_pubkey_hex"])
    s2_pub = bytes.fromhex(vec["keys"]["student2_pubkey_hex"])

    assert compute_student_tag(s1_pub, session_id).hex() == vec["student_tags"]["student1_tag_hex"]
    assert compute_student_tag(s2_pub, session_id).hex() == vec["student_tags"]["student2_tag_hex"]

    cert = HostCert.parse(bytes.fromhex(vec["host_cert"]["wire_hex"]))
    assert cert.verify(root_pub, now_unix=vec["handshakes"][0]["host_time"])
    assert cert.host_pubkey == host_pub
    assert len(cert.raw) <= 180

    records: list[LogRecord] = []
    prev = GENESIS_HASH
    for idx, hs in enumerate(vec["handshakes"]):
        ch = Challenge.parse(bytes.fromhex(hs["challenge_hex"]))
        assert ch.verify(host_pub)
        assert ch.session_id == session_id
        assert len(ch.raw) <= 100

        ci = CheckIn.parse(bytes.fromhex(hs["checkin_hex"]))
        stu_pub = s1_pub if hs["student"] == "student1" else s2_pub
        assert ci.verify(stu_pub)
        assert ci.rssi_median == hs["rssi_median"]
        assert len(ci.raw) <= 109

        rc = Receipt.parse(bytes.fromhex(hs["receipt_hex"]))
        assert rc.verify(host_pub)
        assert rc.result == 0
        assert len(rc.raw) <= 92

        rec_spec = vec["hash_chain"]["records"][idx]
        rec_hash = compute_log_hash(
            prev,
            rec_spec["seq"],
            rec_spec["host_time"],
            rec_spec["flags"],
            rec_spec["effective_rssi"],
            ci.raw,
        )
        assert rec_hash.hex() == rec_spec["record_hash_hex"]
        records.append(
            LogRecord(
                seq=rec_spec["seq"],
                host_time=rec_spec["host_time"],
                flags=rec_spec["flags"],
                effective_rssi=rec_spec["effective_rssi"],
                raw_checkin=ci.raw,
                prev_hash=prev,
                record_hash=rec_hash,
            )
        )
        prev = rec_hash

    ok, msg, head = verify_hash_chain(records)
    assert ok, msg
    ch_spec = vec["hash_chain"]["chain_head"]
    assert head.hex() == ch_spec["head_hash_hex"]
    assert verify_chain_head(
        host_pub,
        session_id,
        ch_spec["ping_index"],
        ch_spec["record_count"],
        head,
        ch_spec["host_time"],
        bytes.fromhex(ch_spec["signature_hex"]),
    )


def test_every_single_bit_flip_in_checkin_is_rejected():
    vec = _load_vectors()
    s1_pub = bytes.fromhex(vec["keys"]["student1_pubkey_hex"])
    raw = bytearray(bytes.fromhex(vec["handshakes"][0]["checkin_hex"]))
    assert CheckIn.parse(bytes(raw)).verify(s1_pub)

    for byte_idx in range(len(raw)):
        for bit in range(8):
            mutated = bytearray(raw)
            mutated[byte_idx] ^= 1 << bit
            try:
                parsed = CheckIn.parse(bytes(mutated))
            except ProtocolError:
                continue
            assert not parsed.verify(s1_pub), f"Bit flip at byte {byte_idx} bit {bit} unexpectedly verified"


def test_c_station_matches_golden_spec_vectors_byte_for_byte(tmp_path: Path):
    station_dir = ROOT_DIR / "station"
    so_path = tmp_path / "libstation.so"
    subprocess.run(
        [
            "gcc",
            "-std=c11",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-Wpedantic",
            "-fPIC",
            "-shared",
            f"-I{station_dir / 'main'}",
            str(station_dir / "main" / "protocol.c"),
            str(station_dir / "main" / "flash_log.c"),
            str(station_dir / "main" / "rssi_filter.c"),
            str(station_dir / "main" / "sha256.c"),
            "-o",
            str(so_path),
        ],
        check=True,
    )

    lib = ctypes.CDLL(str(so_path))
    vec = _load_vectors()
    session_id = vec["session"]["session_id"]

    # Cross-verify C student_tag against golden vector
    s1_pub = bytes.fromhex(vec["keys"]["student1_pubkey_hex"])
    out_tag = (ctypes.c_uint8 * 8)()
    lib.att1_compute_student_tag(
        (ctypes.c_uint8 * 65).from_buffer_copy(s1_pub),
        ctypes.c_uint32(session_id),
        out_tag,
    )
    assert bytes(out_tag).hex() == vec["student_tags"]["student1_tag_hex"]

    # Cross-verify C log hash chain against golden vector
    prev = bytes(32)
    for idx, hs in enumerate(vec["handshakes"]):
        ci_raw = bytes.fromhex(hs["checkin_hex"])
        rec_spec = vec["hash_chain"]["records"][idx]
        out_hash = (ctypes.c_uint8 * 32)()
        lib.att1_compute_log_hash(
            (ctypes.c_uint8 * 32).from_buffer_copy(prev),
            ctypes.c_uint32(rec_spec["seq"]),
            ctypes.c_uint32(rec_spec["host_time"]),
            ctypes.c_uint16(rec_spec["flags"]),
            ctypes.c_int8(rec_spec["effective_rssi"]),
            (ctypes.c_uint8 * len(ci_raw)).from_buffer_copy(ci_raw),
            ctypes.c_uint16(len(ci_raw)),
            out_hash,
        )
        assert bytes(out_hash).hex() == rec_spec["record_hash_hex"]
        prev = bytes(out_hash)
