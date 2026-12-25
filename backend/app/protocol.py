"""Reference ATT1 binary wire codec, ECDSA P-256 cryptography, hash chain, and attendance scoring.

Implements explicit byte-level parsing with length validation first (no struct casts),
domain-separated ECDSA P-256 SHA-256 ASN.1 DER signing and verification, session-scoped
student tags, append-only SHA-256 hash chaining, and multi-ping classification.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from enum import IntEnum, IntFlag
from typing import Iterable, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

PROTO_VERSION = 0x01
MAX_DER_SIG_LEN = 72
MAX_BLE_ATT_PAYLOAD = 180
NONCE_LEN = 16
TAG_LEN = 8
PUBKEY_SEC1_LEN = 65
NONCE_TTL_SECONDS = 20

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

GENESIS_HASH = b"\x00" * 32


class ReceiptResult(IntEnum):
    OK = 0
    OK_DUPLICATE = 1
    UNKNOWN = 2
    EXPIRED = 3
    BAD_SIG = 4
    WINDOW_CLOSED = 5
    BUSY_RETRY = 6


class CheckinFlags(IntFlag):
    NONE = 0x0000
    COUNTER_REGRESSION = 0x0001
    LOW_RSSI = 0x0002
    UNKNOWN_TAG = 0x0004
    TIMING_ANOMALY = 0x0008
    STATION_RSSI_TRUSTED = 0x0010


REVIEW_MASK = (
    CheckinFlags.COUNTER_REGRESSION
    | CheckinFlags.LOW_RSSI
    | CheckinFlags.UNKNOWN_TAG
    | CheckinFlags.TIMING_ANOMALY
)


class ProtocolError(ValueError):
    """Raised when a wire message fails bounds, type, version, or signature checks."""


def _rd_u32(buf: bytes, offset: int) -> int:
    return (
        (buf[offset] << 24)
        | (buf[offset + 1] << 16)
        | (buf[offset + 2] << 8)
        | buf[offset + 3]
    )


def _rd_i8(buf: bytes, offset: int) -> int:
    val = buf[offset]
    return val - 256 if val >= 128 else val


def generate_p256_keypair() -> tuple[ec.EllipticCurvePrivateKey, bytes]:
    priv = ec.generate_private_key(ec.SECP256R1())
    pub = priv.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )
    return priv, pub


def load_p256_public_key(sec1_bytes: bytes) -> ec.EllipticCurvePublicKey:
    if len(sec1_bytes) != PUBKEY_SEC1_LEN or sec1_bytes[0] != 0x04:
        raise ProtocolError("P-256 public key must be 65-byte uncompressed SEC1 (0x04 || X || Y)")
    try:
        return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), sec1_bytes)
    except ValueError as exc:
        raise ProtocolError(f"Invalid P-256 public key point: {exc}") from exc


def verify_ecdsa_der(pubkey_sec1: bytes, domain_prefix: bytes, body: bytes, signature: bytes) -> bool:
    if not (1 <= len(signature) <= MAX_DER_SIG_LEN):
        return False
    try:
        pub = load_p256_public_key(pubkey_sec1)
        pub.verify(signature, domain_prefix + body, ec.ECDSA(hashes.SHA256()))
        return True
    except (ProtocolError, InvalidSignature):
        return False


def compute_student_tag(student_pubkey_sec1: bytes, session_id: int) -> bytes:
    if len(student_pubkey_sec1) != PUBKEY_SEC1_LEN or student_pubkey_sec1[0] != 0x04:
        raise ProtocolError("student_pubkey must be 65-byte uncompressed SEC1")
    if not (0 <= session_id <= 0xFFFFFFFF):
        raise ProtocolError("session_id out of uint32 range")
    return hashlib.sha256(b"TAG" + student_pubkey_sec1 + struct.pack(">I", session_id)).digest()[:TAG_LEN]


@dataclass(frozen=True)
class HostCert:
    proto_version: int
    host_id: int
    course_id: int
    valid_from: int
    valid_to: int
    host_pubkey: bytes
    signature: bytes
    raw: bytes

    @property
    def signed_body(self) -> bytes:
        return self.raw[:83]

    @classmethod
    def create(
        cls,
        root_key: ec.EllipticCurvePrivateKey,
        host_id: int,
        course_id: int,
        valid_from: int,
        valid_to: int,
        host_pubkey: bytes,
    ) -> HostCert:
        load_p256_public_key(host_pubkey)
        if valid_to < valid_from:
            raise ProtocolError("valid_to must be >= valid_from")
        body = struct.pack(">BBIIII", MSG_HOST_CERT, PROTO_VERSION, host_id, course_id, valid_from, valid_to) + host_pubkey
        sig = root_key.sign(DOMAIN_HOST_CERT + body, ec.ECDSA(hashes.SHA256()))
        raw = body + struct.pack(">B", len(sig)) + sig
        return cls.parse(raw)

    @classmethod
    def parse(cls, raw: bytes) -> HostCert:
        if len(raw) < 84 or len(raw) > MAX_BLE_ATT_PAYLOAD:
            raise ProtocolError("HOST_CERT length out of bounds")
        if raw[0] != MSG_HOST_CERT or raw[1] != PROTO_VERSION:
            raise ProtocolError("HOST_CERT bad message type or version")
        sig_len = raw[83]
        if sig_len == 0 or sig_len > MAX_DER_SIG_LEN or len(raw) != 84 + sig_len:
            raise ProtocolError("HOST_CERT invalid signature length")
        host_pubkey = bytes(raw[18:83])
        load_p256_public_key(host_pubkey)
        return cls(
            proto_version=raw[1],
            host_id=_rd_u32(raw, 2),
            course_id=_rd_u32(raw, 6),
            valid_from=_rd_u32(raw, 10),
            valid_to=_rd_u32(raw, 14),
            host_pubkey=host_pubkey,
            signature=bytes(raw[84:]),
            raw=bytes(raw),
        )

    def verify(self, root_pubkey: bytes, now_unix: int | None = None) -> bool:
        if not verify_ecdsa_der(root_pubkey, DOMAIN_HOST_CERT, self.signed_body, self.signature):
            return False
        if now_unix is not None and not (self.valid_from <= now_unix <= self.valid_to):
            return False
        return True


@dataclass(frozen=True)
class Challenge:
    proto_version: int
    session_id: int
    host_nonce: bytes
    host_time: int
    ping_index: int
    signature: bytes
    raw: bytes

    @property
    def signed_body(self) -> bytes:
        return self.raw[:27]

    @classmethod
    def create(
        cls,
        host_key: ec.EllipticCurvePrivateKey,
        session_id: int,
        host_nonce: bytes,
        host_time: int,
        ping_index: int,
    ) -> Challenge:
        if len(host_nonce) != NONCE_LEN:
            raise ProtocolError("host_nonce must be 16 bytes")
        if not (0 <= ping_index <= 255):
            raise ProtocolError("ping_index must be 0..255")
        body = struct.pack(">BBI16sIB", MSG_CHALLENGE, PROTO_VERSION, session_id, host_nonce, host_time, ping_index)
        sig = host_key.sign(DOMAIN_CHALLENGE + body, ec.ECDSA(hashes.SHA256()))
        raw = body + struct.pack(">B", len(sig)) + sig
        return cls.parse(raw)

    @classmethod
    def parse(cls, raw: bytes) -> Challenge:
        if len(raw) < 28 or len(raw) > 100:
            raise ProtocolError("CHALLENGE length out of bounds")
        if raw[0] != MSG_CHALLENGE or raw[1] != PROTO_VERSION:
            raise ProtocolError("CHALLENGE bad message type or version")
        sig_len = raw[27]
        if sig_len == 0 or sig_len > MAX_DER_SIG_LEN or len(raw) != 28 + sig_len:
            raise ProtocolError("CHALLENGE invalid signature length")
        return cls(
            proto_version=raw[1],
            session_id=_rd_u32(raw, 2),
            host_nonce=bytes(raw[6:22]),
            host_time=_rd_u32(raw, 22),
            ping_index=raw[26],
            signature=bytes(raw[28:]),
            raw=bytes(raw),
        )

    def verify(self, host_pubkey: bytes) -> bool:
        return verify_ecdsa_der(host_pubkey, DOMAIN_CHALLENGE, self.signed_body, self.signature)


@dataclass(frozen=True)
class CheckIn:
    proto_version: int
    session_id: int
    host_nonce: bytes
    student_tag: bytes
    device_counter: int
    rssi_median: int
    ping_index: int
    signature: bytes
    raw: bytes

    @property
    def signed_body(self) -> bytes:
        return self.raw[:36]

    @classmethod
    def create(
        cls,
        student_key: ec.EllipticCurvePrivateKey,
        session_id: int,
        host_nonce: bytes,
        student_tag: bytes,
        device_counter: int,
        rssi_median: int,
        ping_index: int,
    ) -> CheckIn:
        if len(host_nonce) != NONCE_LEN or len(student_tag) != TAG_LEN:
            raise ProtocolError("Invalid nonce or student_tag length")
        if not (-128 <= rssi_median <= 127):
            raise ProtocolError("rssi_median must fit in signed int8")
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
        sig = student_key.sign(DOMAIN_CHECKIN + body, ec.ECDSA(hashes.SHA256()))
        raw = body + struct.pack(">B", len(sig)) + sig
        return cls.parse(raw)

    @classmethod
    def parse(cls, raw: bytes) -> CheckIn:
        if len(raw) < 37 or len(raw) > 109:
            raise ProtocolError("CHECKIN length out of bounds")
        if raw[0] != MSG_CHECKIN or raw[1] != PROTO_VERSION:
            raise ProtocolError("CHECKIN bad message type or version")
        sig_len = raw[36]
        if sig_len == 0 or sig_len > MAX_DER_SIG_LEN or len(raw) != 37 + sig_len:
            raise ProtocolError("CHECKIN invalid signature length")
        return cls(
            proto_version=raw[1],
            session_id=_rd_u32(raw, 2),
            host_nonce=bytes(raw[6:22]),
            student_tag=bytes(raw[22:30]),
            device_counter=_rd_u32(raw, 30),
            rssi_median=_rd_i8(raw, 34),
            ping_index=raw[35],
            signature=bytes(raw[37:]),
            raw=bytes(raw),
        )

    def verify(self, student_pubkey: bytes) -> bool:
        return verify_ecdsa_der(student_pubkey, DOMAIN_CHECKIN, self.signed_body, self.signature)


@dataclass(frozen=True)
class Receipt:
    result: ReceiptResult
    session_id: int
    student_tag: bytes
    ping_index: int
    host_time: int
    signature: bytes
    raw: bytes

    @property
    def signed_body(self) -> bytes:
        return self.raw[:19]

    @classmethod
    def create(
        cls,
        host_key: ec.EllipticCurvePrivateKey,
        result: ReceiptResult,
        session_id: int,
        student_tag: bytes,
        ping_index: int,
        host_time: int,
    ) -> Receipt:
        if len(student_tag) != TAG_LEN:
            raise ProtocolError("student_tag must be 8 bytes")
        body = struct.pack(">BBI8sBI", MSG_RECEIPT, int(result), session_id, student_tag, ping_index, host_time)
        sig = host_key.sign(DOMAIN_RECEIPT + body, ec.ECDSA(hashes.SHA256()))
        raw = body + struct.pack(">B", len(sig)) + sig
        return cls.parse(raw)

    @classmethod
    def parse(cls, raw: bytes) -> Receipt:
        if len(raw) < 20 or len(raw) > 92:
            raise ProtocolError("RECEIPT length out of bounds")
        if raw[0] != MSG_RECEIPT:
            raise ProtocolError("RECEIPT bad message type")
        try:
            result = ReceiptResult(raw[1])
        except ValueError as exc:
            raise ProtocolError(f"RECEIPT unknown result code: {raw[1]}") from exc
        sig_len = raw[19]
        if sig_len == 0 or sig_len > MAX_DER_SIG_LEN or len(raw) != 20 + sig_len:
            raise ProtocolError("RECEIPT invalid signature length")
        return cls(
            result=result,
            session_id=_rd_u32(raw, 2),
            student_tag=bytes(raw[6:14]),
            ping_index=raw[14],
            host_time=_rd_u32(raw, 15),
            signature=bytes(raw[20:]),
            raw=bytes(raw),
        )

    def verify(self, host_pubkey: bytes) -> bool:
        return verify_ecdsa_der(host_pubkey, DOMAIN_RECEIPT, self.signed_body, self.signature)


@dataclass(frozen=True)
class LogRecord:
    seq: int
    host_time: int
    flags: int
    effective_rssi: int
    raw_checkin: bytes
    prev_hash: bytes
    record_hash: bytes


def compute_log_hash(
    prev_hash: bytes,
    seq: int,
    host_time: int,
    flags: int,
    effective_rssi: int,
    raw_checkin: bytes,
) -> bytes:
    if len(prev_hash) != 32:
        raise ProtocolError("prev_hash must be 32 bytes")
    if not (-128 <= effective_rssi <= 127):
        raise ProtocolError("effective_rssi must fit in signed int8")
    header = struct.pack(">IIHbH", seq, host_time, flags, effective_rssi, len(raw_checkin))
    return hashlib.sha256(DOMAIN_LOG + prev_hash + header + raw_checkin).digest()


def verify_hash_chain(records: Sequence[LogRecord]) -> tuple[bool, str, bytes]:
    prev = GENESIS_HASH
    for idx, rec in enumerate(records):
        if rec.seq != idx:
            return False, f"sequence gap at index {idx}: got {rec.seq}", prev
        if rec.prev_hash != prev:
            return False, f"prev_hash mismatch at seq {rec.seq}", prev
        expected = compute_log_hash(
            prev,
            rec.seq,
            rec.host_time,
            rec.flags,
            rec.effective_rssi,
            rec.raw_checkin,
        )
        if rec.record_hash != expected:
            return False, f"record_hash mismatch at seq {rec.seq}", prev
        prev = expected
    return True, "OK", prev


def sign_chain_head(
    host_key: ec.EllipticCurvePrivateKey,
    session_id: int,
    ping_index: int,
    record_count: int,
    head_hash: bytes,
    host_time: int,
) -> bytes:
    body = struct.pack(">IBI32sI", session_id, ping_index, record_count, head_hash, host_time)
    return host_key.sign(DOMAIN_CHAINHEAD + body, ec.ECDSA(hashes.SHA256()))


def verify_chain_head(
    host_pubkey: bytes,
    session_id: int,
    ping_index: int,
    record_count: int,
    head_hash: bytes,
    host_time: int,
    signature: bytes,
) -> bool:
    if len(head_hash) != 32:
        return False
    body = struct.pack(">IBI32sI", session_id, ping_index, record_count, head_hash, host_time)
    return verify_ecdsa_der(host_pubkey, DOMAIN_CHAINHEAD, body, signature)


def classify_attendance(
    valid_pings: Iterable[int],
    flags_list: Iterable[int],
    total_pings: int = 3,
    min_present_pings: int = 2,
) -> str:
    """Classify attendance into present, partial, absent, or review per spec Section 8."""
    pings = sorted(set(valid_pings))
    has_review_flag = any((int(f) & int(REVIEW_MASK)) != 0 for f in flags_list)
    if has_review_flag:
        return "review"
    if not pings:
        return "absent"
    if total_pings <= 1:
        return "present"
    has_boundary = (0 in pings) or ((total_pings - 1) in pings)
    if len(pings) >= min_present_pings and has_boundary:
        return "present"
    return "partial"
