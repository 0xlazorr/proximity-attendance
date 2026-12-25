"""Relational storage layer (SQLite parity with migrations/001_initial_schema.sql).

Enforces:
- At most one active device per student via partial unique index.
- Idempotent check-in sync resolving multi-station/duplicate uploads by earliest valid host_time.
- Isolated manual overrides table with mandatory reason and immutable audit trail.
"""

from __future__ import annotations

import sqlite3
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

SQLITE_DDL = """
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;

CREATE TABLE IF NOT EXISTS users (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    institution_id  TEXT NOT NULL UNIQUE,
    display_name    TEXT NOT NULL,
    role            TEXT NOT NULL CHECK (role IN ('student', 'lecturer', 'admin')),
    created_at      INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS devices (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id             INTEGER NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    public_key_hex      TEXT NOT NULL UNIQUE,
    platform            TEXT NOT NULL CHECK (platform IN ('android', 'ios')),
    attestation_result  TEXT NOT NULL,
    status              TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
    enrolled_at         INTEGER NOT NULL,
    revoked_at          INTEGER,
    revocation_reason   TEXT
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_devices_one_active_per_user
    ON devices(user_id) WHERE status = 'active';

CREATE TABLE IF NOT EXISTS courses (
    id          INTEGER PRIMARY KEY,
    code        TEXT NOT NULL UNIQUE,
    title       TEXT NOT NULL,
    lecturer_id INTEGER NOT NULL REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS enrollments (
    course_id   INTEGER NOT NULL REFERENCES courses(id) ON DELETE CASCADE,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    enrolled_at INTEGER NOT NULL,
    PRIMARY KEY (course_id, user_id)
);

CREATE TABLE IF NOT EXISTS hosts (
    id              INTEGER PRIMARY KEY,
    kind            TEXT NOT NULL CHECK (kind IN ('phone', 'station')),
    label           TEXT NOT NULL,
    public_key_hex  TEXT NOT NULL UNIQUE,
    cert_raw_hex    TEXT NOT NULL,
    valid_from      INTEGER NOT NULL,
    valid_to        INTEGER NOT NULL,
    created_at      INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    id               INTEGER PRIMARY KEY,
    course_id        INTEGER NOT NULL REFERENCES courses(id),
    range_profile    TEXT NOT NULL CHECK (range_profile IN ('tight', 'classroom', 'hall')),
    rssi_threshold   INTEGER NOT NULL,
    total_pings      INTEGER NOT NULL DEFAULT 3 CHECK (total_pings >= 1 AND total_pings <= 16),
    strict_biometric INTEGER NOT NULL DEFAULT 0,
    status           TEXT NOT NULL CHECK (status IN ('CONFIGURED', 'WINDOW_OPEN', 'WINDOW_CLOSED', 'FINALIZED', 'SYNCED')),
    created_at       INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS session_hosts (
    session_id  INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    host_id     INTEGER NOT NULL REFERENCES hosts(id) ON DELETE RESTRICT,
    PRIMARY KEY (session_id, host_id)
);

CREATE TABLE IF NOT EXISTS checkins (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id      INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    ping_index      INTEGER NOT NULL,
    user_id         INTEGER REFERENCES users(id),
    student_tag_hex TEXT NOT NULL,
    raw_signed_hex  TEXT NOT NULL,
    effective_rssi  INTEGER NOT NULL,
    flags           INTEGER NOT NULL,
    host_time       INTEGER NOT NULL,
    host_id         INTEGER NOT NULL REFERENCES hosts(id),
    seq             INTEGER NOT NULL,
    prev_hash_hex   TEXT NOT NULL,
    record_hash_hex TEXT NOT NULL,
    created_at      INTEGER NOT NULL,
    UNIQUE (session_id, user_id, ping_index)
);

CREATE TABLE IF NOT EXISTS chain_heads (
    session_id      INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    host_id         INTEGER NOT NULL REFERENCES hosts(id),
    ping_index      INTEGER NOT NULL,
    record_count    INTEGER NOT NULL,
    head_hash_hex   TEXT NOT NULL,
    host_time       INTEGER NOT NULL,
    signature_hex   TEXT NOT NULL,
    PRIMARY KEY (session_id, host_id, ping_index)
);

CREATE TABLE IF NOT EXISTS overrides (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id  INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    user_id     INTEGER NOT NULL REFERENCES users(id),
    new_status  TEXT NOT NULL CHECK (new_status IN ('present', 'partial', 'absent', 'review')),
    reason      TEXT NOT NULL CHECK (LENGTH(TRIM(reason)) >= 5),
    actor_id    INTEGER NOT NULL REFERENCES users(id),
    created_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS attendance (
    session_id       INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    user_id          INTEGER NOT NULL REFERENCES users(id),
    status           TEXT NOT NULL CHECK (status IN ('present', 'partial', 'absent', 'review')),
    override_applied INTEGER NOT NULL DEFAULT 0,
    computed_at      INTEGER NOT NULL,
    PRIMARY KEY (session_id, user_id)
);

CREATE TABLE IF NOT EXISTS audit_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    actor       TEXT NOT NULL,
    action      TEXT NOT NULL,
    target      TEXT NOT NULL,
    detail      TEXT NOT NULL DEFAULT '',
    created_at  INTEGER NOT NULL
);
"""


class AttendanceStore:
    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self.db_path = str(db_path)
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(SQLITE_DDL)
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    def _audit(self, actor: str, action: str, target: str, detail: str = "") -> None:
        self._conn.execute(
            "INSERT INTO audit_log (actor, action, target, detail, created_at) VALUES (?, ?, ?, ?, ?)",
            (actor, action, target, detail, int(time.time())),
        )

    def create_user(self, institution_id: str, display_name: str, role: str) -> Dict[str, Any]:
        now = int(time.time())
        cur = self._conn.execute(
            "INSERT INTO users (institution_id, display_name, role, created_at) VALUES (?, ?, ?, ?)",
            (institution_id.strip(), display_name.strip(), role, now),
        )
        self._audit("system", "create_user", institution_id, f"role={role}")
        self._conn.commit()
        return self.get_user(cur.lastrowid)

    def get_user(self, user_id: int) -> Optional[Dict[str, Any]]:
        row = self._conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return dict(row) if row else None

    def get_user_by_institution_id(self, institution_id: str) -> Optional[Dict[str, Any]]:
        row = self._conn.execute(
            "SELECT * FROM users WHERE institution_id = ?", (institution_id.strip(),)
        ).fetchone()
        return dict(row) if row else None

    def enroll_device(
        self,
        user_id: int,
        public_key_hex: str,
        platform: str,
        attestation_result: str,
    ) -> Dict[str, Any]:
        now = int(time.time())
        cur = self._conn.execute(
            """
            INSERT INTO devices (user_id, public_key_hex, platform, attestation_result, status, enrolled_at)
            VALUES (?, ?, ?, ?, 'active', ?)
            """,
            (user_id, public_key_hex.lower(), platform, attestation_result, now),
        )
        self._audit(f"user:{user_id}", "enroll_device", f"device:{cur.lastrowid}", f"platform={platform}")
        self._conn.commit()
        return dict(self._conn.execute("SELECT * FROM devices WHERE id = ?", (cur.lastrowid,)).fetchone())

    def get_device(self, device_id: int) -> Optional[Dict[str, Any]]:
        row = self._conn.execute("SELECT * FROM devices WHERE id = ?", (device_id,)).fetchone()
        return dict(row) if row else None

    def revoke_device(self, device_id: int, actor: str, reason: str) -> Dict[str, Any]:
        dev = self.get_device(device_id)
        if not dev:
            raise KeyError(f"device {device_id} not found")
        if dev["status"] == "revoked":
            raise ValueError(f"device {device_id} already revoked")
        now = int(time.time())
        self._conn.execute(
            "UPDATE devices SET status = 'revoked', revoked_at = ?, revocation_reason = ? WHERE id = ?",
            (now, reason.strip(), device_id),
        )
        self._audit(actor, "revoke_device", f"device:{device_id}", reason.strip())
        self._conn.commit()
        return self.get_device(device_id)

    def create_course(self, course_id: int, code: str, title: str, lecturer_id: int) -> Dict[str, Any]:
        self._conn.execute(
            "INSERT INTO courses (id, code, title, lecturer_id) VALUES (?, ?, ?, ?)",
            (course_id, code.strip(), title.strip(), lecturer_id),
        )
        self._audit(f"user:{lecturer_id}", "create_course", f"course:{course_id}", code.strip())
        self._conn.commit()
        return dict(self._conn.execute("SELECT * FROM courses WHERE id = ?", (course_id,)).fetchone())

    def enroll_student_in_course(self, course_id: int, user_id: int) -> None:
        self._conn.execute(
            "INSERT OR IGNORE INTO enrollments (course_id, user_id, enrolled_at) VALUES (?, ?, ?)",
            (course_id, user_id, int(time.time())),
        )
        self._conn.commit()

    def register_host(
        self,
        host_id: int,
        kind: str,
        label: str,
        public_key_hex: str,
        cert_raw_hex: str,
        valid_from: int,
        valid_to: int,
    ) -> Dict[str, Any]:
        now = int(time.time())
        self._conn.execute(
            """
            INSERT INTO hosts (id, kind, label, public_key_hex, cert_raw_hex, valid_from, valid_to, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                kind=excluded.kind,
                label=excluded.label,
                public_key_hex=excluded.public_key_hex,
                cert_raw_hex=excluded.cert_raw_hex,
                valid_from=excluded.valid_from,
                valid_to=excluded.valid_to
            """,
            (host_id, kind, label, public_key_hex.lower(), cert_raw_hex.lower(), valid_from, valid_to, now),
        )
        self._audit("system", "register_host", f"host:{host_id}", f"kind={kind}")
        self._conn.commit()
        return dict(self._conn.execute("SELECT * FROM hosts WHERE id = ?", (host_id,)).fetchone())

    def get_host(self, host_id: int) -> Optional[Dict[str, Any]]:
        row = self._conn.execute("SELECT * FROM hosts WHERE id = ?", (host_id,)).fetchone()
        return dict(row) if row else None

    def create_session(
        self,
        session_id: int,
        course_id: int,
        host_ids: List[int],
        range_profile: str,
        rssi_threshold: int,
        total_pings: int = 3,
        strict_biometric: bool = False,
    ) -> Dict[str, Any]:
        now = int(time.time())
        self._conn.execute(
            """
            INSERT INTO sessions (id, course_id, range_profile, rssi_threshold, total_pings, strict_biometric, status, created_at)
            VALUES (?, ?, ?, ?, ?, ?, 'CONFIGURED', ?)
            """,
            (session_id, course_id, range_profile, rssi_threshold, total_pings, int(strict_biometric), now),
        )
        for hid in host_ids:
            self._conn.execute(
                "INSERT INTO session_hosts (session_id, host_id) VALUES (?, ?)",
                (session_id, hid),
            )
        self._audit("system", "create_session", f"session:{session_id}", f"profile={range_profile}")
        self._conn.commit()
        return self.get_session(session_id)

    def get_session(self, session_id: int) -> Optional[Dict[str, Any]]:
        row = self._conn.execute("SELECT * FROM sessions WHERE id = ?", (session_id,)).fetchone()
        if not row:
            return None
        sess = dict(row)
        host_rows = self._conn.execute(
            "SELECT host_id FROM session_hosts WHERE session_id = ? ORDER BY host_id",
            (session_id,),
        ).fetchall()
        sess["host_ids"] = [r["host_id"] for r in host_rows]
        return sess

    def get_enrolled_active_roster(self, course_id: int) -> List[Dict[str, Any]]:
        rows = self._conn.execute(
            """
            SELECT u.id AS user_id, u.institution_id, u.display_name, d.id AS device_id,
                   d.public_key_hex, d.platform, d.status AS device_status
            FROM enrollments e
            JOIN users u ON u.id = e.user_id
            LEFT JOIN devices d ON d.user_id = u.id AND d.status = 'active'
            WHERE e.course_id = ?
            ORDER BY u.id
            """,
            (course_id,),
        ).fetchall()
        return [dict(r) for r in rows]

    def upsert_checkin_earliest(
        self,
        session_id: int,
        ping_index: int,
        user_id: Optional[int],
        student_tag_hex: str,
        raw_signed_hex: str,
        effective_rssi: int,
        flags: int,
        host_time: int,
        host_id: int,
        seq: int,
        prev_hash_hex: str,
        record_hash_hex: str,
    ) -> str:
        """Insert or resolve multi-station duplicate by keeping earliest valid host_time."""
        now = int(time.time())
        if user_id is None:
            # Unknown student tags enter review without overwriting known student slots
            existing = self._conn.execute(
                """
                SELECT id FROM checkins
                WHERE session_id = ? AND user_id IS NULL AND student_tag_hex = ? AND ping_index = ?
                """,
                (session_id, student_tag_hex, ping_index),
            ).fetchone()
            if existing:
                return "duplicate"
            self._conn.execute(
                """
                INSERT INTO checkins (
                    session_id, ping_index, user_id, student_tag_hex, raw_signed_hex,
                    effective_rssi, flags, host_time, host_id, seq, prev_hash_hex, record_hash_hex, created_at
                ) VALUES (?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    session_id, ping_index, student_tag_hex, raw_signed_hex,
                    effective_rssi, flags, host_time, host_id, seq, prev_hash_hex, record_hash_hex, now,
                ),
            )
            return "inserted"

        existing = self._conn.execute(
            "SELECT id, host_time FROM checkins WHERE session_id = ? AND user_id = ? AND ping_index = ?",
            (session_id, user_id, ping_index),
        ).fetchone()
        if existing is None:
            self._conn.execute(
                """
                INSERT INTO checkins (
                    session_id, ping_index, user_id, student_tag_hex, raw_signed_hex,
                    effective_rssi, flags, host_time, host_id, seq, prev_hash_hex, record_hash_hex, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    session_id, ping_index, user_id, student_tag_hex, raw_signed_hex,
                    effective_rssi, flags, host_time, host_id, seq, prev_hash_hex, record_hash_hex, now,
                ),
            )
            return "inserted"

        if host_time < existing["host_time"]:
            self._conn.execute(
                """
                UPDATE checkins
                SET raw_signed_hex = ?, effective_rssi = ?, flags = ?, host_time = ?,
                    host_id = ?, seq = ?, prev_hash_hex = ?, record_hash_hex = ?
                WHERE id = ?
                """,
                (
                    raw_signed_hex, effective_rssi, flags, host_time,
                    host_id, seq, prev_hash_hex, record_hash_hex, existing["id"],
                ),
            )
            return "updated_earlier"
        return "duplicate"

    def save_chain_head(
        self,
        session_id: int,
        host_id: int,
        ping_index: int,
        record_count: int,
        head_hash_hex: str,
        host_time: int,
        signature_hex: str,
    ) -> None:
        self._conn.execute(
            """
            INSERT INTO chain_heads (session_id, host_id, ping_index, record_count, head_hash_hex, host_time, signature_hex)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(session_id, host_id, ping_index) DO UPDATE SET
                record_count=excluded.record_count,
                head_hash_hex=excluded.head_hash_hex,
                host_time=excluded.host_time,
                signature_hex=excluded.signature_hex
            """,
            (session_id, host_id, ping_index, record_count, head_hash_hex, host_time, signature_hex),
        )

    def mark_session_synced(self, session_id: int) -> None:
        self._conn.execute("UPDATE sessions SET status = 'SYNCED' WHERE id = ?", (session_id,))

    def commit(self) -> None:
        self._conn.commit()

    def rollback(self) -> None:
        self._conn.rollback()

    def list_checkins(self, session_id: int) -> List[Dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT * FROM checkins WHERE session_id = ? ORDER BY host_time, seq",
            (session_id,),
        ).fetchall()
        return [dict(r) for r in rows]

    def add_override(
        self,
        session_id: int,
        user_id: int,
        new_status: str,
        reason: str,
        actor_id: int,
    ) -> Dict[str, Any]:
        clean_reason = reason.strip()
        if len(clean_reason) < 5:
            raise ValueError("Override reason must be at least 5 characters")
        now = int(time.time())
        cur = self._conn.execute(
            """
            INSERT INTO overrides (session_id, user_id, new_status, reason, actor_id, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (session_id, user_id, new_status, clean_reason, actor_id, now),
        )
        self._audit(
            f"user:{actor_id}",
            "manual_override",
            f"session:{session_id}:user:{user_id}",
            f"status={new_status}; reason={clean_reason}",
        )
        self._conn.commit()
        return dict(self._conn.execute("SELECT * FROM overrides WHERE id = ?", (cur.lastrowid,)).fetchone())

    def list_overrides(self, session_id: int) -> List[Dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT * FROM overrides WHERE session_id = ? ORDER BY created_at, id",
            (session_id,),
        ).fetchall()
        return [dict(r) for r in rows]

    def save_attendance_rows(self, session_id: int, rows: List[Dict[str, Any]]) -> None:
        now = int(time.time())
        for item in rows:
            self._conn.execute(
                """
                INSERT INTO attendance (session_id, user_id, status, override_applied, computed_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(session_id, user_id) DO UPDATE SET
                    status=excluded.status,
                    override_applied=excluded.override_applied,
                    computed_at=excluded.computed_at
                """,
                (session_id, item["user_id"], item["status"], int(item["override_applied"]), now),
            )
        self._conn.commit()

    def list_audit_log(self) -> List[Dict[str, Any]]:
        rows = self._conn.execute("SELECT * FROM audit_log ORDER BY id").fetchall()
        return [dict(r) for r in rows]
