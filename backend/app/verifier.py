"""Offline BLE Host Simulator Engine and Zero-Trust Backend Sync Verifier.

- OfflineHostEngine: Executes the exact Stage 1/2/3 host checklist with one-shot 20s nonces,
  explicit HostSessionFSM, precomputed O(1) student_tag roster, counter regression detection,
  idempotent duplicate receipts, SHA-256 hash-chained log, and signed chain heads.
- BackendSyncVerifier: Re-verifies uploaded batches from scratch (HOST_CERT, every raw student
  CHECKIN ECDSA P-256 signature, SHA-256 hash chain, signed chain heads, and receipt appeals).
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple

from cryptography.hazmat.primitives.asymmetric import ec

from app.fsm import HostSessionFSM, HostSessionState
from app.protocol import (
    GENESIS_HASH,
    NONCE_TTL_SECONDS,
    Challenge,
    CheckIn,
    CheckinFlags,
    HostCert,
    LogRecord,
    ProtocolError,
    Receipt,
    ReceiptResult,
    compute_log_hash,
    compute_student_tag,
    sign_chain_head,
    verify_chain_head,
    verify_hash_chain,
)
from app.storage import AttendanceStore


@dataclass
class PendingNonce:
    value: bytes
    issued_at: int
    ping_index: int


@dataclass
class SignedChainHead:
    ping_index: int
    record_count: int
    head_hash: bytes
    host_time: int
    signature: bytes


class OfflineHostEngine:
    """Reference offline attendance host (Android phone host or ESP32 classroom station)."""

    def __init__(
        self,
        session_id: int,
        host_id: int,
        host_key: ec.EllipticCurvePrivateKey,
        host_cert: HostCert,
        roster_pubkeys: Dict[int, bytes],
        rssi_threshold: int = -80,
        trusted_host_rssi: bool = False,
        max_slots: int = 3,
        clock: Callable[[], int] | None = None,
    ) -> None:
        self.session_id = session_id
        self.host_id = host_id
        self.host_key = host_key
        self.host_cert = host_cert
        self.rssi_threshold = rssi_threshold
        self.trusted_host_rssi = trusted_host_rssi
        self.max_slots = max_slots
        self._clock = clock or (lambda: 1796700000)

        self.fsm = HostSessionFSM()
        self.tag_to_student: Dict[bytes, Tuple[int, bytes]] = {}
        for user_id, pubkey in roster_pubkeys.items():
            tag = compute_student_tag(pubkey, session_id)
            self.tag_to_student[tag] = (user_id, pubkey)

        self.pending_nonces: Dict[str, PendingNonce] = {}
        self.last_counter_by_user: Dict[int, int] = {}
        self.records: List[LogRecord] = []
        self.receipts_by_key: Dict[Tuple[bytes, int], Receipt] = {}
        self.chain_heads: List[SignedChainHead] = []

    @property
    def head_hash(self) -> bytes:
        return self.records[-1].record_hash if self.records else GENESIS_HASH

    def open_ping(self, ping_index: int) -> None:
        self.fsm.open_window(ping_index)

    def close_ping(self) -> SignedChainHead:
        if self.fsm.state != HostSessionState.WINDOW_OPEN or self.fsm.active_ping_index is None:
            raise RuntimeError("No ping window is open")
        ping_index = self.fsm.active_ping_index
        now = self._clock()
        sig = sign_chain_head(
            self.host_key,
            self.session_id,
            ping_index,
            len(self.records),
            self.head_hash,
            now,
        )
        head = SignedChainHead(
            ping_index=ping_index,
            record_count=len(self.records),
            head_hash=self.head_hash,
            host_time=now,
            signature=sig,
        )
        self.chain_heads.append(head)
        self.pending_nonces.clear()
        self.fsm.close_window()
        return head

    def issue_challenge(self, conn_id: str, nonce: bytes | None = None) -> Challenge:
        if self.fsm.state != HostSessionState.WINDOW_OPEN or self.fsm.active_ping_index is None:
            raise RuntimeError("Cannot issue challenge while window is closed")
        if conn_id not in self.pending_nonces and len(self.pending_nonces) >= self.max_slots:
            raise RuntimeError("Host connection slots full (BUSY_RETRY)")
        now = self._clock()
        n = nonce if nonce is not None else secrets.token_bytes(16)
        self.pending_nonces[conn_id] = PendingNonce(value=n, issued_at=now, ping_index=self.fsm.active_ping_index)
        return Challenge.create(self.host_key, self.session_id, n, now, self.fsm.active_ping_index)

    def handle_checkin(
        self,
        conn_id: str,
        raw_checkin: bytes,
        host_measured_rssi: Optional[int] = None,
    ) -> Receipt:
        now = self._clock()
        try:
            msg = CheckIn.parse(raw_checkin)
        except ProtocolError:
            return Receipt.create(
                self.host_key,
                ReceiptResult.BAD_SIG,
                self.session_id,
                b"\x00" * 8,
                self.fsm.active_ping_index or 0,
                now,
            )

        if self.fsm.state != HostSessionState.WINDOW_OPEN or self.fsm.active_ping_index != msg.ping_index:
            return Receipt.create(
                self.host_key,
                ReceiptResult.WINDOW_CLOSED,
                self.session_id,
                msg.student_tag,
                msg.ping_index,
                now,
            )

        if msg.session_id != self.session_id:
            return Receipt.create(
                self.host_key,
                ReceiptResult.BAD_SIG,
                self.session_id,
                msg.student_tag,
                msg.ping_index,
                now,
            )

        # One-shot nonce consumption
        pending = self.pending_nonces.pop(conn_id, None)
        if pending is None or pending.value != msg.host_nonce:
            return Receipt.create(
                self.host_key,
                ReceiptResult.EXPIRED,
                self.session_id,
                msg.student_tag,
                msg.ping_index,
                now,
            )
        age = now - pending.issued_at
        if age < 0 or age > NONCE_TTL_SECONDS:
            return Receipt.create(
                self.host_key,
                ReceiptResult.EXPIRED,
                self.session_id,
                msg.student_tag,
                msg.ping_index,
                now,
            )

        roster_entry = self.tag_to_student.get(msg.student_tag)
        if roster_entry is None:
            return Receipt.create(
                self.host_key,
                ReceiptResult.UNKNOWN,
                self.session_id,
                msg.student_tag,
                msg.ping_index,
                now,
            )

        user_id, student_pubkey = roster_entry
        if not msg.verify(student_pubkey):
            return Receipt.create(
                self.host_key,
                ReceiptResult.BAD_SIG,
                self.session_id,
                msg.student_tag,
                msg.ping_index,
                now,
            )

        # Idempotent retry for already logged (student_tag, ping_index)
        dup_key = (msg.student_tag, msg.ping_index)
        if dup_key in self.receipts_by_key:
            orig = self.receipts_by_key[dup_key]
            return Receipt.create(
                self.host_key,
                ReceiptResult.OK_DUPLICATE,
                orig.session_id,
                orig.student_tag,
                orig.ping_index,
                orig.host_time,
            )

        flags = CheckinFlags.NONE
        last_cnt = self.last_counter_by_user.get(user_id)
        if last_cnt is not None and msg.device_counter <= last_cnt:
            flags |= CheckinFlags.COUNTER_REGRESSION
        self.last_counter_by_user[user_id] = max(last_cnt or 0, msg.device_counter)

        if self.trusted_host_rssi and host_measured_rssi is not None:
            effective_rssi = host_measured_rssi
            flags |= CheckinFlags.STATION_RSSI_TRUSTED
        else:
            effective_rssi = msg.rssi_median

        if effective_rssi < self.rssi_threshold:
            flags |= CheckinFlags.LOW_RSSI

        if age >= NONCE_TTL_SECONDS - 2:
            flags |= CheckinFlags.TIMING_ANOMALY

        prev = self.head_hash
        seq = len(self.records)
        rec_hash = compute_log_hash(prev, seq, now, int(flags), effective_rssi, msg.raw)
        rec = LogRecord(
            seq=seq,
            host_time=now,
            flags=int(flags),
            effective_rssi=effective_rssi,
            raw_checkin=msg.raw,
            prev_hash=prev,
            record_hash=rec_hash,
        )
        self.records.append(rec)

        receipt = Receipt.create(
            self.host_key,
            ReceiptResult.OK,
            self.session_id,
            msg.student_tag,
            msg.ping_index,
            now,
        )
        self.receipts_by_key[dup_key] = receipt
        return receipt

    def export_sync_batch(self) -> Dict[str, Any]:
        return {
            "host_id": self.host_id,
            "host_cert_hex": self.host_cert.raw.hex(),
            "records": [
                {
                    "seq": r.seq,
                    "host_time": r.host_time,
                    "flags": r.flags,
                    "effective_rssi": r.effective_rssi,
                    "raw_checkin_hex": r.raw_checkin.hex(),
                    "prev_hash_hex": r.prev_hash.hex(),
                    "record_hash_hex": r.record_hash.hex(),
                }
                for r in self.records
            ],
            "chain_heads": [
                {
                    "ping_index": ch.ping_index,
                    "record_count": ch.record_count,
                    "head_hash_hex": ch.head_hash.hex(),
                    "host_time": ch.host_time,
                    "signature_hex": ch.signature.hex(),
                }
                for ch in self.chain_heads
            ],
        }


class SyncVerificationError(ValueError):
    """Raised when an uploaded host batch fails cryptographic or structural verification."""


class BackendSyncVerifier:
    """Zero-trust backend verification engine for synced logs and student receipt appeals."""

    def __init__(self, store: AttendanceStore, root_pubkey: bytes) -> None:
        self.store = store
        self.root_pubkey = root_pubkey

    def verify_and_ingest_batch(self, session_id: int, batch: Dict[str, Any]) -> Dict[str, Any]:
        sess = self.store.get_session(session_id)
        if not sess:
            raise SyncVerificationError(f"session {session_id} not found")

        host_id = int(batch["host_id"])
        if host_id not in sess["host_ids"]:
            raise SyncVerificationError(f"host {host_id} is not authorized for session {session_id}")

        host_row = self.store.get_host(host_id)
        if not host_row:
            raise SyncVerificationError(f"host {host_id} not registered")

        try:
            cert = HostCert.parse(bytes.fromhex(batch["host_cert_hex"]))
        except (ValueError, ProtocolError) as exc:
            raise SyncVerificationError(f"malformed HOST_CERT: {exc}") from exc

        if not cert.verify(self.root_pubkey):
            raise SyncVerificationError("HOST_CERT signature invalid against root public key")
        if cert.host_id != host_id or cert.course_id != sess["course_id"]:
            raise SyncVerificationError("HOST_CERT host_id or course_id mismatch")
        if cert.host_pubkey.hex() != host_row["public_key_hex"]:
            raise SyncVerificationError("HOST_CERT public key does not match registered host")

        # Build roster lookup from currently active enrolled student keys
        roster = self.store.get_enrolled_active_roster(sess["course_id"])
        tag_to_student: Dict[bytes, Tuple[int, bytes]] = {}
        for row in roster:
            if row["public_key_hex"]:
                pk = bytes.fromhex(row["public_key_hex"])
                tag = compute_student_tag(pk, session_id)
                tag_to_student[tag] = (row["user_id"], pk)

        raw_records = batch.get("records", [])
        log_records: List[LogRecord] = []
        parsed_checkins: List[Tuple[LogRecord, CheckIn, Optional[int]]] = []

        for idx, item in enumerate(raw_records):
            try:
                raw_ci = bytes.fromhex(item["raw_checkin_hex"])
                prev_hash = bytes.fromhex(item["prev_hash_hex"])
                rec_hash = bytes.fromhex(item["record_hash_hex"])
                ci = CheckIn.parse(raw_ci)
            except (KeyError, ValueError, ProtocolError) as exc:
                raise SyncVerificationError(f"malformed record at index {idx}: {exc}") from exc

            if ci.session_id != session_id:
                raise SyncVerificationError(f"record {idx} session_id mismatch")
            host_time = int(item["host_time"])
            if not (cert.valid_from <= host_time <= cert.valid_to):
                raise SyncVerificationError(f"record {idx} host_time outside HOST_CERT validity window")

            student_entry = tag_to_student.get(ci.student_tag)
            user_id: Optional[int] = None
            if student_entry is not None:
                user_id, student_pk = student_entry
                if not ci.verify(student_pk):
                    raise SyncVerificationError(f"record {idx} failed student ECDSA P-256 verification")
            else:
                # Unknown or revoked device key cannot pass as verified enrolled student
                raise SyncVerificationError(
                    f"record {idx} references unknown or revoked student_tag {ci.student_tag.hex()}"
                )

            rec = LogRecord(
                seq=int(item["seq"]),
                host_time=host_time,
                flags=int(item["flags"]),
                effective_rssi=int(item["effective_rssi"]),
                raw_checkin=raw_ci,
                prev_hash=prev_hash,
                record_hash=rec_hash,
            )
            log_records.append(rec)
            parsed_checkins.append((rec, ci, user_id))

        ok, msg, computed_head = verify_hash_chain(log_records)
        if not ok:
            raise SyncVerificationError(f"hash chain verification failed: {msg}")

        # Verify every signed chain head
        chain_heads = batch.get("chain_heads", [])
        for ch in chain_heads:
            rc = int(ch["record_count"])
            head_bytes = bytes.fromhex(ch["head_hash_hex"])
            sig_bytes = bytes.fromhex(ch["signature_hex"])
            if rc > len(log_records):
                raise SyncVerificationError(
                    f"chain head claims {rc} records, only {len(log_records)} uploaded (possible deletion)"
                )
            expected_hash = GENESIS_HASH if rc == 0 else log_records[rc - 1].record_hash
            if head_bytes != expected_hash:
                raise SyncVerificationError("chain head hash does not match uploaded record chain")
            if not verify_chain_head(
                cert.host_pubkey,
                session_id,
                int(ch["ping_index"]),
                rc,
                head_bytes,
                int(ch["host_time"]),
                sig_bytes,
            ):
                raise SyncVerificationError("invalid host chain head signature")

        # Persist idempotently inside a single transaction
        verdicts: List[Dict[str, Any]] = []
        try:
            for rec, ci, user_id in parsed_checkins:
                outcome = self.store.upsert_checkin_earliest(
                    session_id=session_id,
                    ping_index=ci.ping_index,
                    user_id=user_id,
                    student_tag_hex=ci.student_tag.hex(),
                    raw_signed_hex=rec.raw_checkin.hex(),
                    effective_rssi=rec.effective_rssi,
                    flags=rec.flags,
                    host_time=rec.host_time,
                    host_id=host_id,
                    seq=rec.seq,
                    prev_hash_hex=rec.prev_hash.hex(),
                    record_hash_hex=rec.record_hash.hex(),
                )
                verdicts.append({"seq": rec.seq, "user_id": user_id, "ping_index": ci.ping_index, "outcome": outcome})

            for ch in chain_heads:
                self.store.save_chain_head(
                    session_id=session_id,
                    host_id=host_id,
                    ping_index=int(ch["ping_index"]),
                    record_count=int(ch["record_count"]),
                    head_hash_hex=ch["head_hash_hex"],
                    host_time=int(ch["host_time"]),
                    signature_hex=ch["signature_hex"],
                )

            self.store.mark_session_synced(session_id)
            self.store.commit()
        except Exception:
            self.store.rollback()
            raise

        return {
            "session_id": session_id,
            "host_id": host_id,
            "verified_records": len(parsed_checkins),
            "head_hash_hex": computed_head.hex(),
            "verdicts": verdicts,
        }

    def verify_student_receipt_appeal(
        self,
        session_id: int,
        host_id: int,
        user_id: int,
        receipt_hex: str,
    ) -> Dict[str, Any]:
        """Allow a student to submit a host-signed RECEIPT when a host record was lost or deleted."""
        sess = self.store.get_session(session_id)
        if not sess:
            raise SyncVerificationError(f"session {session_id} not found")
        if host_id not in sess["host_ids"]:
            raise SyncVerificationError(f"host {host_id} is not authorized for session {session_id}")

        host_row = self.store.get_host(host_id)
        if not host_row:
            raise SyncVerificationError(f"host {host_id} not found")

        receipt = Receipt.parse(bytes.fromhex(receipt_hex))
        if receipt.session_id != session_id:
            raise SyncVerificationError("receipt session_id mismatch")
        if receipt.result not in (ReceiptResult.OK, ReceiptResult.OK_DUPLICATE):
            raise SyncVerificationError(f"receipt does not represent accepted presence ({receipt.result.name})")
        if not receipt.verify(bytes.fromhex(host_row["public_key_hex"])):
            raise SyncVerificationError("receipt host ECDSA signature verification failed")

        roster = self.store.get_enrolled_active_roster(sess["course_id"])
        student_row = next((r for r in roster if r["user_id"] == user_id), None)
        if not student_row or not student_row["public_key_hex"]:
            raise SyncVerificationError("student has no active device key on session roster")

        expected_tag = compute_student_tag(bytes.fromhex(student_row["public_key_hex"]), session_id)
        if receipt.student_tag != expected_tag:
            raise SyncVerificationError("receipt student_tag does not belong to appealing student")

        outcome = self.store.upsert_checkin_earliest(
            session_id=session_id,
            ping_index=receipt.ping_index,
            user_id=user_id,
            student_tag_hex=receipt.student_tag.hex(),
            raw_signed_hex=receipt.raw.hex(),
            effective_rssi=-70,
            flags=int(CheckinFlags.NONE),
            host_time=receipt.host_time,
            host_id=host_id,
            seq=-1,
            prev_hash_hex=GENESIS_HASH.hex(),
            record_hash_hex=GENESIS_HASH.hex(),
        )
        self.store.commit()
        return {"accepted": True, "outcome": outcome, "ping_index": receipt.ping_index}
