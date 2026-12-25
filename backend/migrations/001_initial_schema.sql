-- Proximity Attendance System (ATT1) - Initial Relational Schema (PostgreSQL / Supabase)
-- Enforces 1 active device key per student, idempotent check-in sync, separated manual overrides,
-- and an immutable administrative audit trail.

CREATE TABLE IF NOT EXISTS users (
    id              BIGSERIAL PRIMARY KEY,
    institution_id  TEXT NOT NULL UNIQUE,
    display_name    TEXT NOT NULL,
    role            TEXT NOT NULL CHECK (role IN ('student', 'lecturer', 'admin')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS devices (
    id                  BIGSERIAL PRIMARY KEY,
    user_id             BIGINT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    public_key_hex      TEXT NOT NULL UNIQUE,
    platform            TEXT NOT NULL CHECK (platform IN ('android', 'ios')),
    attestation_result  TEXT NOT NULL,
    status              TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
    enrolled_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at          TIMESTAMPTZ,
    revocation_reason   TEXT
);

-- Enforce at most ONE active device per student
CREATE UNIQUE INDEX IF NOT EXISTS uq_devices_one_active_per_user
    ON devices(user_id) WHERE status = 'active';

CREATE TABLE IF NOT EXISTS courses (
    id          BIGINT PRIMARY KEY,
    code        TEXT NOT NULL UNIQUE,
    title       TEXT NOT NULL,
    lecturer_id BIGINT NOT NULL REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS enrollments (
    course_id   BIGINT NOT NULL REFERENCES courses(id) ON DELETE CASCADE,
    user_id     BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    enrolled_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (course_id, user_id)
);

CREATE TABLE IF NOT EXISTS hosts (
    id              BIGINT PRIMARY KEY,
    kind            TEXT NOT NULL CHECK (kind IN ('phone', 'station')),
    label           TEXT NOT NULL,
    public_key_hex  TEXT NOT NULL UNIQUE,
    cert_raw_hex    TEXT NOT NULL,
    valid_from      BIGINT NOT NULL,
    valid_to        BIGINT NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS sessions (
    id              BIGINT PRIMARY KEY,
    course_id       BIGINT NOT NULL REFERENCES courses(id),
    range_profile   TEXT NOT NULL CHECK (range_profile IN ('tight', 'classroom', 'hall')),
    rssi_threshold  INTEGER NOT NULL,
    total_pings     INTEGER NOT NULL DEFAULT 3 CHECK (total_pings >= 1 AND total_pings <= 16),
    strict_biometric BOOLEAN NOT NULL DEFAULT FALSE,
    status          TEXT NOT NULL CHECK (status IN ('CONFIGURED', 'WINDOW_OPEN', 'WINDOW_CLOSED', 'FINALIZED', 'SYNCED')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS session_hosts (
    session_id  BIGINT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    host_id     BIGINT NOT NULL REFERENCES hosts(id) ON DELETE RESTRICT,
    PRIMARY KEY (session_id, host_id)
);

CREATE TABLE IF NOT EXISTS pings (
    session_id  BIGINT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    ping_index  INTEGER NOT NULL CHECK (ping_index >= 0 AND ping_index <= 255),
    opened_at   BIGINT NOT NULL,
    closed_at   BIGINT,
    PRIMARY KEY (session_id, ping_index)
);

-- Idempotent per (session_id, user_id, ping_index); multi-station merges keep earliest valid host_time
CREATE TABLE IF NOT EXISTS checkins (
    id              BIGSERIAL PRIMARY KEY,
    session_id      BIGINT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    ping_index      INTEGER NOT NULL,
    user_id         BIGINT REFERENCES users(id),
    student_tag_hex TEXT NOT NULL,
    raw_signed_hex  TEXT NOT NULL,
    effective_rssi  INTEGER NOT NULL,
    flags           INTEGER NOT NULL,
    host_time       BIGINT NOT NULL,
    host_id         BIGINT NOT NULL REFERENCES hosts(id),
    seq             INTEGER NOT NULL,
    prev_hash_hex   TEXT NOT NULL,
    record_hash_hex TEXT NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (session_id, user_id, ping_index)
);

CREATE TABLE IF NOT EXISTS chain_heads (
    session_id      BIGINT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    host_id         BIGINT NOT NULL REFERENCES hosts(id),
    ping_index      INTEGER NOT NULL,
    record_count    INTEGER NOT NULL,
    head_hash_hex   TEXT NOT NULL,
    host_time       BIGINT NOT NULL,
    signature_hex   TEXT NOT NULL,
    PRIMARY KEY (session_id, host_id, ping_index)
);

-- Overrides are intentionally isolated from raw checkins and always surface in reports
CREATE TABLE IF NOT EXISTS overrides (
    id          BIGSERIAL PRIMARY KEY,
    session_id  BIGINT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    user_id     BIGINT NOT NULL REFERENCES users(id),
    new_status  TEXT NOT NULL CHECK (new_status IN ('present', 'partial', 'absent', 'review')),
    reason      TEXT NOT NULL CHECK (LENGTH(TRIM(reason)) >= 5),
    actor_id    BIGINT NOT NULL REFERENCES users(id),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS attendance (
    session_id      BIGINT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    user_id         BIGINT NOT NULL REFERENCES users(id),
    status          TEXT NOT NULL CHECK (status IN ('present', 'partial', 'absent', 'review')),
    override_applied BOOLEAN NOT NULL DEFAULT FALSE,
    computed_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (session_id, user_id)
);

CREATE TABLE IF NOT EXISTS audit_log (
    id          BIGSERIAL PRIMARY KEY,
    actor       TEXT NOT NULL,
    action      TEXT NOT NULL,
    target      TEXT NOT NULL,
    detail      TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
