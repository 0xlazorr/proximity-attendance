"""FastAPI Cloud Backend for Proximity Attendance System (Stage 2 & Stage 3).

Provides:
- POST /enroll: Institutional enrollment with OS attestation & 1-active-device-per-student lock
- POST /devices/{device_id}/revoke: Lost/stolen device revocation + immutable audit trail
- GET  /sessions/{session_id}/package: Server-signed offline session package + HOST_CERT(s)
- POST /sessions/{session_id}/sync: Zero-trust idempotent log & chain-head verification
- POST /sessions/{session_id}/overrides: Separated lecturer manual overrides with mandatory reason
- POST /sessions/{session_id}/receipt-appeal: Student-held signed RECEIPT verification
- GET  /reports/sessions/{session_id} and .csv: Attendance reports with explicit override flags
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from typing import Any, Dict, List, Optional

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi import FastAPI, HTTPException, Response
from pydantic import BaseModel, Field

from app.protocol import (
    HostCert,
    ProtocolError,
    compute_student_tag,
    generate_p256_keypair,
    load_p256_public_key,
)
from app.reports import compute_session_report, render_report_csv
from app.storage import AttendanceStore
from app.verifier import BackendSyncVerifier, SyncVerificationError

RANGE_DEFAULTS = {
    "tight": -65,
    "classroom": -80,
    "hall": -88,
}


class CreateUserRequest(BaseModel):
    institution_id: str = Field(min_length=2, max_length=64)
    display_name: str = Field(min_length=1, max_length=128)
    role: str = Field(pattern="^(student|lecturer|admin)$")


class EnrollDeviceRequest(BaseModel):
    institution_id: str
    public_key_hex: str
    platform: str = Field(pattern="^(android|ios)$")
    attestation_token: str = Field(min_length=8)


class RevokeDeviceRequest(BaseModel):
    actor: str = Field(min_length=2)
    reason: str = Field(min_length=5)


class CreateCourseRequest(BaseModel):
    course_id: int = Field(ge=1)
    code: str = Field(min_length=2, max_length=32)
    title: str = Field(min_length=2, max_length=128)
    lecturer_id: int = Field(ge=1)


class CourseEnrollRequest(BaseModel):
    user_id: int = Field(ge=1)


class RegisterHostRequest(BaseModel):
    host_id: int = Field(ge=1)
    kind: str = Field(pattern="^(phone|station)$")
    label: str = Field(min_length=1, max_length=64)
    course_id: int = Field(ge=1)
    public_key_hex: str
    validity_hours: int = Field(default=24, ge=1, le=720)


class CreateSessionRequest(BaseModel):
    session_id: int = Field(ge=1, le=0xFFFFFFFF)
    course_id: int = Field(ge=1)
    host_ids: List[int] = Field(min_length=1)
    range_profile: str = Field(default="classroom", pattern="^(tight|classroom|hall)$")
    rssi_threshold: Optional[int] = Field(default=None, ge=-110, le=-30)
    total_pings: int = Field(default=3, ge=1, le=16)
    strict_biometric: bool = False


class OverrideRequest(BaseModel):
    user_id: int = Field(ge=1)
    new_status: str = Field(pattern="^(present|partial|absent|review)$")
    reason: str = Field(min_length=5)
    actor_id: int = Field(ge=1)


class ReceiptAppealRequest(BaseModel):
    host_id: int = Field(ge=1)
    user_id: int = Field(ge=1)
    receipt_hex: str


def verify_os_attestation(platform: str, token: str, pubkey_hex: str) -> str:
    """Validate structural OS attestation payload (Play Integrity / Apple App Attest).

    In production, this delegates to Google Play Integrity / Key Attestation and
    Apple App Attest certificate chain validation. Here we validate binding format
    and reject revoked/debug-failed markers deterministically.
    """
    if token.startswith("FAILED:") or "ROOTED" in token.upper() or "JAILBROKEN" in token.upper():
        raise HTTPException(status_code=403, detail="Device attestation failed hardware integrity policy")
    expected_prefix = "play-integrity:" if platform == "android" else "app-attest:"
    if not token.startswith(expected_prefix):
        raise HTTPException(status_code=400, detail=f"Attestation token must use {expected_prefix} format")
    digest = hashlib.sha256((token + ":" + pubkey_hex).encode("utf-8")).hexdigest()[:16]
    return f"verified:{platform}:{digest}"


def create_app(
    store: AttendanceStore | None = None,
    root_key: ec.EllipticCurvePrivateKey | None = None,
) -> FastAPI:
    db = store or AttendanceStore(":memory:")
    if root_key is None:
        rkey, rpub = generate_p256_keypair()
    else:
        rkey = root_key
        rpub = rkey.public_key().public_bytes(
            serialization.Encoding.X962,
            serialization.PublicFormat.UncompressedPoint,
        )

    verifier = BackendSyncVerifier(db, rpub)
    app = FastAPI(title="Proximity Attendance System API", version="1.0.0")
    app.state.store = db
    app.state.root_key = rkey
    app.state.root_pubkey = rpub
    app.state.verifier = verifier

    @app.get("/health")
    def health() -> Dict[str, Any]:
        return {"status": "ok", "root_pubkey_hex": rpub.hex()}

    @app.post("/users")
    def create_user(req: CreateUserRequest) -> Dict[str, Any]:
        try:
            return db.create_user(req.institution_id, req.display_name, req.role)
        except sqlite3.IntegrityError as exc:
            raise HTTPException(status_code=409, detail="Institution ID already exists") from exc

    @app.post("/enroll")
    def enroll_device(req: EnrollDeviceRequest) -> Dict[str, Any]:
        user = db.get_user_by_institution_id(req.institution_id)
        if not user:
            raise HTTPException(status_code=404, detail="Unknown institution_id")
        try:
            pub_bytes = bytes.fromhex(req.public_key_hex)
            load_p256_public_key(pub_bytes)
        except (ValueError, ProtocolError) as exc:
            raise HTTPException(status_code=400, detail=f"Invalid ECDSA P-256 public key: {exc}") from exc

        attestation_status = verify_os_attestation(req.platform, req.attestation_token, pub_bytes.hex())
        try:
            dev = db.enroll_device(user["id"], pub_bytes.hex(), req.platform, attestation_status)
        except sqlite3.IntegrityError as exc:
            raise HTTPException(
                status_code=409,
                detail="Student already has an active device or public key is already bound to another account",
            ) from exc
        return {"status": "enrolled", "device": dev}

    @app.post("/devices/{device_id}/revoke")
    def revoke_device(device_id: int, req: RevokeDeviceRequest) -> Dict[str, Any]:
        try:
            dev = db.revoke_device(device_id, req.actor, req.reason)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        return {"status": "revoked", "device": dev}

    @app.post("/courses")
    def create_course(req: CreateCourseRequest) -> Dict[str, Any]:
        try:
            return db.create_course(req.course_id, req.code, req.title, req.lecturer_id)
        except sqlite3.IntegrityError as exc:
            raise HTTPException(status_code=409, detail="Course already exists or invalid lecturer") from exc

    @app.post("/courses/{course_id}/enroll")
    def course_enroll(course_id: int, req: CourseEnrollRequest) -> Dict[str, Any]:
        try:
            db.enroll_student_in_course(course_id, req.user_id)
        except sqlite3.IntegrityError as exc:
            raise HTTPException(status_code=400, detail="Invalid course_id or user_id") from exc
        return {"status": "enrolled", "course_id": course_id, "user_id": req.user_id}

    @app.post("/hosts")
    def register_host(req: RegisterHostRequest) -> Dict[str, Any]:
        try:
            pub_bytes = bytes.fromhex(req.public_key_hex)
            load_p256_public_key(pub_bytes)
        except (ValueError, ProtocolError) as exc:
            raise HTTPException(status_code=400, detail=f"Invalid host public key: {exc}") from exc

        now = int(time.time())
        valid_from = now - 60
        valid_to = now + req.validity_hours * 3600
        cert = HostCert.create(rkey, req.host_id, req.course_id, valid_from, valid_to, pub_bytes)
        host = db.register_host(
            req.host_id,
            req.kind,
            req.label,
            pub_bytes.hex(),
            cert.raw.hex(),
            valid_from,
            valid_to,
        )
        return host

    @app.post("/sessions")
    def create_session(req: CreateSessionRequest) -> Dict[str, Any]:
        threshold = req.rssi_threshold if req.rssi_threshold is not None else RANGE_DEFAULTS[req.range_profile]
        try:
            return db.create_session(
                req.session_id,
                req.course_id,
                req.host_ids,
                req.range_profile,
                threshold,
                req.total_pings,
                req.strict_biometric,
            )
        except sqlite3.IntegrityError as exc:
            raise HTTPException(status_code=409, detail="Session ID conflict or invalid course/host reference") from exc

    @app.get("/sessions/{session_id}/package")
    def get_session_package(session_id: int) -> Dict[str, Any]:
        sess = db.get_session(session_id)
        if not sess:
            raise HTTPException(status_code=404, detail="Session not found")

        roster_rows = db.get_enrolled_active_roster(sess["course_id"])
        roster_entries = []
        for r in roster_rows:
            if r["public_key_hex"]:
                pk = bytes.fromhex(r["public_key_hex"])
                tag = compute_student_tag(pk, session_id)
                roster_entries.append(
                    {
                        "user_id": r["user_id"],
                        "institution_id": r["institution_id"],
                        "student_tag_hex": tag.hex(),
                        "public_key_hex": r["public_key_hex"],
                    }
                )

        hosts = []
        for hid in sess["host_ids"]:
            h = db.get_host(hid)
            if h:
                hosts.append(
                    {
                        "host_id": h["id"],
                        "kind": h["kind"],
                        "label": h["label"],
                        "host_cert_hex": h["cert_raw_hex"],
                    }
                )

        payload = {
            "session_id": sess["id"],
            "course_id": sess["course_id"],
            "range_profile": sess["range_profile"],
            "rssi_threshold": sess["rssi_threshold"],
            "total_pings": sess["total_pings"],
            "strict_biometric": bool(sess["strict_biometric"]),
            "hosts": hosts,
            "roster": roster_entries,
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        pkg_sig = rkey.sign(b"ATT1-PACKAGE" + canonical, ec.ECDSA(hashes.SHA256()))
        return {
            "package": payload,
            "root_pubkey_hex": rpub.hex(),
            "package_signature_hex": pkg_sig.hex(),
        }

    @app.post("/sessions/{session_id}/sync")
    def sync_session_batch(session_id: int, batch: Dict[str, Any]) -> Dict[str, Any]:
        try:
            return verifier.verify_and_ingest_batch(session_id, batch)
        except SyncVerificationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/sessions/{session_id}/overrides")
    def create_override(session_id: int, req: OverrideRequest) -> Dict[str, Any]:
        if not db.get_session(session_id):
            raise HTTPException(status_code=404, detail="Session not found")
        try:
            return db.add_override(session_id, req.user_id, req.new_status, req.reason, req.actor_id)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/sessions/{session_id}/receipt-appeal")
    def submit_receipt_appeal(session_id: int, req: ReceiptAppealRequest) -> Dict[str, Any]:
        try:
            return verifier.verify_student_receipt_appeal(session_id, req.host_id, req.user_id, req.receipt_hex)
        except (SyncVerificationError, ProtocolError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/reports/sessions/{session_id}.csv")
    def get_session_report_csv(session_id: int) -> Response:
        try:
            report = compute_session_report(db, session_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return Response(content=render_report_csv(report), media_type="text/csv")

    @app.get("/reports/sessions/{session_id}")
    def get_session_report(session_id: int) -> Dict[str, Any]:
        try:
            return compute_session_report(db, session_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/audit-log")
    def get_audit_log() -> List[Dict[str, Any]]:
        return db.list_audit_log()

    return app


app = create_app()
