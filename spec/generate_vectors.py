"""Deterministic reference generator for Proximity Attendance (ATT1) golden test vectors.

Generates /spec/test-vectors.json using deterministic private keys and nonces so that
Python (backend), C (ESP32 station), Kotlin (Android), and Swift (iOS) implementations
can verify byte-for-byte identical encoding, tag derivation, ECDSA P-256 DER signatures,
and SHA-256 hash-chain computation.
"""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

PROTO_VERSION = 0x01
MSG_CHECKIN = 0x01
MSG_CHALLENGE = 0x02
MSG_RECEIPT = 0x03
MSG_HOST_CERT = 0x04

DOMAIN_HOST_CERT = b"ATT1-HOSTCERT"
DOMAIN_CHALLENGE = b"ATT1-CHALLENGE"
DOMAIN_CHECKIN = b"ATT1-CHECKIN"
DOMAIN_RECEIPT = b"ATT1-RECEIPT"
DOMAIN_LOG = b"ATT1-LOG"
DOMAIN_CHAINHEAD = b"ATT1-CHAINHEAD"

SERVICE_UUID = "7b9f4c10-6a8e-4e52-9b1c-8f2a4d6e0001"
CHAR_HOST_CERT_UUID = "7b9f4c10-6a8e-4e52-9b1c-8f2a4d6e0002"
CHAR_CHALLENGE_UUID = "7b9f4c10-6a8e-4e52-9b1c-8f2a4d6e0003"
CHAR_CHECKIN_UUID = "7b9f4c10-6a8e-4e52-9b1c-8f2a4d6e0004"
CHAR_RECEIPT_UUID = "7b9f4c10-6a8e-4e52-9b1c-8f2a4d6e0005"
CHAR_ADMIN_UUID = "7b9f4c10-6a8e-4e52-9b1c-8f2a4d6e0006"


def derive_p256_key(seed_label: bytes) -> ec.EllipticCurvePrivateKey:
    """Derive a deterministic non-zero P-256 scalar from a fixed test label."""
    order = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    digest = hashlib.sha256(seed_label).digest()
    scalar = (int.from_bytes(digest, "big") % (order - 1)) + 1
    return ec.derive_private_key(scalar, ec.SECP256R1())


def pubkey_sec1(key: ec.EllipticCurvePrivateKey) -> bytes:
    raw = key.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )
    assert len(raw) == 65 and raw[0] == 0x04
    return raw


def compute_student_tag(student_pubkey_65: bytes, session_id: int) -> bytes:
    assert len(student_pubkey_65) == 65
    return hashlib.sha256(b"TAG" + student_pubkey_65 + struct.pack(">I", session_id)).digest()[:8]


def encode_host_cert(
    root_key: ec.EllipticCurvePrivateKey,
    host_id: int,
    course_id: int,
    valid_from: int,
    valid_to: int,
    host_pubkey: bytes,
) -> bytes:
    body = struct.pack(">BBIIII", MSG_HOST_CERT, PROTO_VERSION, host_id, course_id, valid_from, valid_to) + host_pubkey
    assert len(body) == 83
    sig = root_key.sign(DOMAIN_HOST_CERT + body, ec.ECDSA(hashes.SHA256()))
    assert len(sig) <= 72
    return body + struct.pack(">B", len(sig)) + sig


def encode_challenge(
    host_key: ec.EllipticCurvePrivateKey,
    session_id: int,
    host_nonce: bytes,
    host_time: int,
    ping_index: int,
) -> bytes:
    assert len(host_nonce) == 16
    body = struct.pack(">BBI16sIB", MSG_CHALLENGE, PROTO_VERSION, session_id, host_nonce, host_time, ping_index)
    assert len(body) == 27
    sig = host_key.sign(DOMAIN_CHALLENGE + body, ec.ECDSA(hashes.SHA256()))
    assert len(sig) <= 72
    return body + struct.pack(">B", len(sig)) + sig


def encode_checkin(
    student_key: ec.EllipticCurvePrivateKey,
    session_id: int,
    host_nonce: bytes,
    student_tag: bytes,
    device_counter: int,
    rssi_median: int,
    ping_index: int,
) -> bytes:
    assert len(host_nonce) == 16 and len(student_tag) == 8
    body = struct.pack(
        ">BBI16s8sIbB",
        MSG_CHECKIN,
        PROTO_VERSION,
        session_id,
        host_nonce,
        student_tag,
        device_counter,
        rssi_median,
        ping_index,
    )
    assert len(body) == 36
    sig = student_key.sign(DOMAIN_CHECKIN + body, ec.ECDSA(hashes.SHA256()))
    assert len(sig) <= 72
    return body + struct.pack(">B", len(sig)) + sig


def encode_receipt(
    host_key: ec.EllipticCurvePrivateKey,
    result: int,
    session_id: int,
    student_tag: bytes,
    ping_index: int,
    host_time: int,
) -> bytes:
    assert len(student_tag) == 8
    body = struct.pack(">BBI8sBI", MSG_RECEIPT, result, session_id, student_tag, ping_index, host_time)
    assert len(body) == 19
    sig = host_key.sign(DOMAIN_RECEIPT + body, ec.ECDSA(hashes.SHA256()))
    assert len(sig) <= 72
    return body + struct.pack(">B", len(sig)) + sig


def compute_log_hash(
    prev_hash: bytes,
    seq: int,
    host_time: int,
    flags: int,
    effective_rssi: int,
    raw_checkin: bytes,
) -> bytes:
    assert len(prev_hash) == 32
    header = struct.pack(">IIHbH", seq, host_time, flags, effective_rssi, len(raw_checkin))
    return hashlib.sha256(DOMAIN_LOG + prev_hash + header + raw_checkin).digest()


def sign_chain_head(
    host_key: ec.EllipticCurvePrivateKey,
    session_id: int,
    ping_index: int,
    record_count: int,
    head_hash: bytes,
    host_time: int,
) -> bytes:
    assert len(head_hash) == 32
    payload = DOMAIN_CHAINHEAD + struct.pack(">IBI32sI", session_id, ping_index, record_count, head_hash, host_time)
    return host_key.sign(payload, ec.ECDSA(hashes.SHA256()))


def main() -> None:
    root_key = derive_p256_key(b"ATT1-TEST-VECTOR-ROOT-KEY-V1")
    host_key = derive_p256_key(b"ATT1-TEST-VECTOR-HOST-KEY-V1")
    student1_key = derive_p256_key(b"ATT1-TEST-VECTOR-STUDENT-1-V1")
    student2_key = derive_p256_key(b"ATT1-TEST-VECTOR-STUDENT-2-V1")

    root_pub = pubkey_sec1(root_key)
    host_pub = pubkey_sec1(host_key)
    s1_pub = pubkey_sec1(student1_key)
    s2_pub = pubkey_sec1(student2_key)

    session_id = 0x20261208
    host_id = 101
    course_id = 404
    valid_from = 1796688000
    valid_to = 1796774400
    host_time_1 = 1796700000
    host_time_2 = 1796700004
    nonce_1 = bytes.fromhex("00112233445566778899aabbccddeeff")
    nonce_2 = bytes.fromhex("ffeeddccbbaa99887766554433221100")

    s1_tag = compute_student_tag(s1_pub, session_id)
    s2_tag = compute_student_tag(s2_pub, session_id)

    host_cert_raw = encode_host_cert(root_key, host_id, course_id, valid_from, valid_to, host_pub)
    challenge_1_raw = encode_challenge(host_key, session_id, nonce_1, host_time_1, ping_index=0)
    checkin_1_raw = encode_checkin(
        student1_key,
        session_id=session_id,
        host_nonce=nonce_1,
        student_tag=s1_tag,
        device_counter=1,
        rssi_median=-67,
        ping_index=0,
    )
    receipt_1_raw = encode_receipt(host_key, 0, session_id, s1_tag, 0, host_time_1)

    challenge_2_raw = encode_challenge(host_key, session_id, nonce_2, host_time_2, ping_index=0)
    checkin_2_raw = encode_checkin(
        student2_key,
        session_id=session_id,
        host_nonce=nonce_2,
        student_tag=s2_tag,
        device_counter=7,
        rssi_median=-74,
        ping_index=0,
    )
    receipt_2_raw = encode_receipt(host_key, 0, session_id, s2_tag, 0, host_time_2)

    genesis = b"\x00" * 32
    rec0_hash = compute_log_hash(genesis, seq=0, host_time=host_time_1, flags=0x0010, effective_rssi=-67, raw_checkin=checkin_1_raw)
    rec1_hash = compute_log_hash(rec0_hash, seq=1, host_time=host_time_2, flags=0x0010, effective_rssi=-74, raw_checkin=checkin_2_raw)
    chain_head_sig = sign_chain_head(host_key, session_id, ping_index=0, record_count=2, head_hash=rec1_hash, host_time=host_time_2 + 10)

    vectors = {
        "protocol_version": PROTO_VERSION,
        "uuids": {
            "service": SERVICE_UUID,
            "host_cert": CHAR_HOST_CERT_UUID,
            "challenge": CHAR_CHALLENGE_UUID,
            "checkin": CHAR_CHECKIN_UUID,
            "receipt": CHAR_RECEIPT_UUID,
            "admin": CHAR_ADMIN_UUID,
        },
        "keys": {
            "root_pubkey_hex": root_pub.hex(),
            "host_pubkey_hex": host_pub.hex(),
            "student1_pubkey_hex": s1_pub.hex(),
            "student2_pubkey_hex": s2_pub.hex(),
        },
        "session": {
            "session_id": session_id,
            "host_id": host_id,
            "course_id": course_id,
            "valid_from": valid_from,
            "valid_to": valid_to,
        },
        "student_tags": {
            "student1_tag_hex": s1_tag.hex(),
            "student2_tag_hex": s2_tag.hex(),
        },
        "host_cert": {
            "wire_hex": host_cert_raw.hex(),
            "signed_body_len": 83,
        },
        "handshakes": [
            {
                "student": "student1",
                "host_nonce_hex": nonce_1.hex(),
                "host_time": host_time_1,
                "ping_index": 0,
                "device_counter": 1,
                "rssi_median": -67,
                "challenge_hex": challenge_1_raw.hex(),
                "checkin_hex": checkin_1_raw.hex(),
                "receipt_hex": receipt_1_raw.hex(),
            },
            {
                "student": "student2",
                "host_nonce_hex": nonce_2.hex(),
                "host_time": host_time_2,
                "ping_index": 0,
                "device_counter": 7,
                "rssi_median": -74,
                "challenge_hex": challenge_2_raw.hex(),
                "checkin_hex": checkin_2_raw.hex(),
                "receipt_hex": receipt_2_raw.hex(),
            },
        ],
        "hash_chain": {
            "genesis_hex": genesis.hex(),
            "records": [
                {
                    "seq": 0,
                    "host_time": host_time_1,
                    "flags": 0x0010,
                    "effective_rssi": -67,
                    "prev_hash_hex": genesis.hex(),
                    "record_hash_hex": rec0_hash.hex(),
                },
                {
                    "seq": 1,
                    "host_time": host_time_2,
                    "flags": 0x0010,
                    "effective_rssi": -74,
                    "prev_hash_hex": rec0_hash.hex(),
                    "record_hash_hex": rec1_hash.hex(),
                },
            ],
            "chain_head": {
                "ping_index": 0,
                "record_count": 2,
                "head_hash_hex": rec1_hash.hex(),
                "host_time": host_time_2 + 10,
                "signature_hex": chain_head_sig.hex(),
            },
        },
    }

    out_path = Path(__file__).resolve().parent / "test-vectors.json"
    out_path.write_text(json.dumps(vectors, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote golden test vectors to {out_path}")


if __name__ == "__main__":
    main()
