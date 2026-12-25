# Proximity Attendance System Protocol Specification (ATT1)

Version: `1` (`0x01`)
Status: Frozen wire specification for Stage 1 (Android), Stage 2 (iOS + Backend), and Stage 3 (ESP32 Station + Multi-Station Tools)

## 1. Design Invariants

1. **Interactive presence proof over GATT**: Proof of presence requires a live BLE GATT connection with a fresh per-connection 16-byte CSPRNG host nonce that expires in 20 seconds and is consumed on first check-in attempt.
2. **Offline cryptographic verification**: Every device uses ECDSA P-256 (`secp256r1`) with SHA-256 and ASN.1 DER signatures (at most 72 bytes). Public keys use uncompressed SEC1 encoding (65 bytes: `0x04 || X(32) || Y(32)`).
3. **MTU safety across Android, iOS, and ESP32**: Every GATT message fits inside 180 bytes so it fits in a single ATT operation under iOS (~185-byte negotiated MTU).
4. **No custom advertisement payload dependence**: Hosts advertise a fixed 128-bit service UUID. Optional Android/ESP32 service data (2-byte session short ID + 1-byte flags) is advisory only; protocol correctness relies exclusively on GATT reads, writes, and notifications.
5. **No BLE link-layer pairing**: Application-layer ECDSA signatures provide integrity and authenticity without OS pairing dialogs or bonded cache failures.
6. **Explicit byte parsing**: All multi-byte integers are unsigned big-endian (except `rssi_median`, which is a signed two's-complement `int8`). Parsers MUST validate length first and perform explicit byte reads rather than struct pointer casts.
7. **Session-scoped privacy**: Student identities never travel on the air. Messages carry an 8-byte session-scoped pseudonym derived from the student's public key and `session_id`.

## 2. BLE GATT Service and Characteristics

- **Attendance Service UUID**: `7b9f4c10-6a8e-4e52-9b1c-8f2a4d6e0001`

| Characteristic | UUID | Access | Max Size | Purpose |
| --- | --- | --- | --- | --- |
| `HOST_CERT` | `7b9f4c10-6a8e-4e52-9b1c-8f2a4d6e0002` | Read (long) | 156 B | Server-signed host certificate verified offline against embedded root key |
| `CHALLENGE` | `7b9f4c10-6a8e-4e52-9b1c-8f2a4d6e0003` | Read | 100 B | Fresh 16-byte per-connection nonce, session ID, ping index, host signature |
| `CHECKIN` | `7b9f4c10-6a8e-4e52-9b1c-8f2a4d6e0004` | Write (with response) | 109 B | Student-signed check-in payload |
| `RECEIPT` | `7b9f4c10-6a8e-4e52-9b1c-8f2a4d6e0005` | Notify | 92 B | Host-signed result; client MUST write CCCD before writing `CHECKIN` |
| `ADMIN` | `7b9f4c10-6a8e-4e52-9b1c-8f2a4d6e0006` | Write / Indicate | 180 B | Stage 3 authenticated ESP32 admin channel (package load, time set, log pull) |

Optional advertisement service data (Android and ESP32 only):
- Bytes `0..1`: `session_short_id` (`session_id & 0xFFFF`, big-endian)
- Byte `2`: `flags` (`bit 0`: ping window open, `bit 1`: host busy / slots full)

## 3. Session-Scoped Pseudonym (`student_tag`)

```
student_tag = SHA-256("TAG" || student_pubkey_65B || uint32_be(session_id))[0..8]
```

Hosts precompute `student_tag -> student_record` for every enrolled student at session start for O(1) verification without exposing permanent identifiers over BLE.

## 4. Wire Message Layouts

All multi-byte integers are big-endian. Slice notation `[start..end)` is half-open (bytes `start` through `end - 1`).

### 4.1 `HOST_CERT` (Host -> Student, max 156 bytes)

| Offset | Size | Field | Description |
| --- | --- | --- | --- |
| 0 | 1 | `msg_type` | `0x04` |
| 1 | 1 | `proto_version` | `0x01` |
| 2 | 4 | `host_id` | Unsigned 32-bit host identifier |
| 6 | 4 | `course_id` | Unsigned 32-bit course identifier |
| 10 | 4 | `valid_from` | Unix timestamp (seconds, UTC) |
| 14 | 4 | `valid_to` | Unix timestamp (seconds, UTC) |
| 18 | 65 | `host_pubkey` | Uncompressed SEC1 ECDSA P-256 public key (`0x04 || X || Y`) |
| 83 | 1 | `sig_len` | ASN.1 DER signature length (`1 <= sig_len <= 72`) |
| 84 | `sig_len` | `root_signature` | ECDSA P-256 SHA-256 DER signature over `"ATT1-HOSTCERT" || bytes[0..83)` |

Exact wire length: `84 + sig_len`.

### 4.2 `CHALLENGE` (Host -> Student, max 100 bytes)

| Offset | Size | Field | Description |
| --- | --- | --- | --- |
| 0 | 1 | `msg_type` | `0x02` |
| 1 | 1 | `proto_version` | `0x01` |
| 2 | 4 | `session_id` | Active attendance session ID |
| 6 | 16 | `host_nonce` | Per-connection CSPRNG nonce (20 s TTL, one-shot) |
| 22 | 4 | `host_time` | Host Unix timestamp (informational ordering only) |
| 26 | 1 | `ping_index` | Active ping index (`0..255`) |
| 27 | 1 | `sig_len` | ASN.1 DER signature length (`1 <= sig_len <= 72`) |
| 28 | `sig_len` | `host_signature` | ECDSA P-256 SHA-256 DER signature over `"ATT1-CHALLENGE" || bytes[0..27)` |

Exact wire length: `28 + sig_len`.

### 4.3 `CHECKIN` (Student -> Host, max 109 bytes)

| Offset | Size | Field | Description |
| --- | --- | --- | --- |
| 0 | 1 | `msg_type` | `0x01` |
| 1 | 1 | `proto_version` | `0x01` |
| 2 | 4 | `session_id` | Echo of `CHALLENGE.session_id` |
| 6 | 16 | `host_nonce` | Echo of `CHALLENGE.host_nonce` |
| 22 | 8 | `student_tag` | `SHA-256("TAG" || student_pubkey || session_id)[0..8]` |
| 30 | 4 | `device_counter` | Strictly monotonic per-device counter |
| 34 | 1 | `rssi_median` | Signed `int8` dBm (median of last 7-10 scan samples) |
| 35 | 1 | `ping_index` | Echo of `CHALLENGE.ping_index` |
| 36 | 1 | `sig_len` | ASN.1 DER signature length (`1 <= sig_len <= 72`) |
| 37 | `sig_len` | `student_signature` | ECDSA P-256 SHA-256 DER signature over `"ATT1-CHECKIN" || bytes[0..36)` |

Exact wire length: `37 + sig_len`.

### 4.4 `RECEIPT` (Host -> Student, max 92 bytes)

| Offset | Size | Field | Description |
| --- | --- | --- | --- |
| 0 | 1 | `msg_type` | `0x03` |
| 1 | 1 | `result` | Result code (`0..6`, see Section 5) |
| 2 | 4 | `session_id` | Attendance session ID |
| 6 | 8 | `student_tag` | Echo of student's session tag |
| 14 | 1 | `ping_index` | Ping index |
| 15 | 4 | `host_time` | Host Unix timestamp when logged/responded |
| 19 | 1 | `sig_len` | ASN.1 DER signature length (`1 <= sig_len <= 72`) |
| 20 | `sig_len` | `host_signature` | ECDSA P-256 SHA-256 DER signature over `"ATT1-RECEIPT" || bytes[0..19)` |

Exact wire length: `20 + sig_len`.

## 5. Result Codes and Record Flags

### Receipt Result Codes

| Code | Name | Meaning |
| --- | --- | --- |
| `0` | `OK` | Valid check-in recorded and appended to host hash chain |
| `1` | `OK_DUPLICATE` | Idempotent retry for already logged `(student_tag, ping_index)` |
| `2` | `UNKNOWN` | `student_tag` not present in session roster (recorded for review) |
| `3` | `EXPIRED` | Missing, mismatched, already-consumed, or >20 s old nonce |
| `4` | `BAD_SIG` | Invalid ECDSA P-256 signature or malformed message |
| `5` | `WINDOW_CLOSED` | No ping window currently open for session |
| `6` | `BUSY_RETRY` | All host connection slots occupied; student should back off and retry |

### Record Anomaly Flags (16-bit bitmask)

| Bit | Value | Name | Trigger |
| --- | --- | --- | --- |
| 0 | `0x0001` | `FLAG_COUNTER_REGRESSION` | `device_counter <= last_seen_counter` for student |
| 1 | `0x0002` | `FLAG_LOW_RSSI` | Trusted station RSSI (or client RSSI) below profile connect threshold |
| 2 | `0x0004` | `FLAG_UNKNOWN_TAG` | Unrecognized `student_tag` |
| 3 | `0x0008` | `FLAG_TIMING_ANOMALY` | Handshake response near expiry boundary or duplicate-device burst |
| 4 | `0x0010` | `FLAG_STATION_RSSI_TRUSTED` | RSSI value measured directly by ESP32 NimBLE host |

## 6. Host Verification Order

1. Parse `CHECKIN` with explicit byte reads and exact length validation (`len == 37 + sig_len`, `msg_type == 0x01`, `proto_version == 0x01`).
2. Confirm session is open and a ping window is active for `ping_index` (else return signed `WINDOW_CLOSED`).
3. Consume the connection's one-shot pending nonce atomically. Reject with `EXPIRED` if absent, mismatched, or `now - issued_at > 20`.
4. Look up `student_tag` in precomputed session roster table (if absent, return `UNKNOWN`).
5. Verify ECDSA P-256 signature over `"ATT1-CHECKIN" || raw[0..36)` using the student's registered public key (else `BAD_SIG`).
6. Compute anomaly flags (`counter <= last_seen_counter`, RSSI threshold check, trusted RSSI bit).
7. If `(student_tag, ping_index)` already exists in the log, return an idempotent signed receipt with `OK_DUPLICATE`.
8. Append record to the hash-chained log and return a host-signed receipt with `OK`.

## 7. Append-Only Hash Chain and Signed Chain Heads

Genesis previous hash is 32 zero bytes (`0x00 * 32`).

For sequence number `seq` (`0, 1, 2, ...`), the record hash is:

```
record_hash = SHA-256(
    "ATT1-LOG"
    || prev_hash_32B
    || uint32_be(seq)
    || uint32_be(host_time)
    || uint16_be(flags)
    || int8(effective_rssi)
    || uint16_be(len(raw_checkin))
    || raw_checkin
)
```

At the close of each ping window, the host signs the chain head:

```
chain_head_sig = ECDSA_Sign(host_privkey,
    "ATT1-CHAINHEAD"
    || uint32_be(session_id)
    || uint8(ping_index)
    || uint32_be(record_count)
    || head_hash_32B
    || uint32_be(host_time)
)
```

## 8. Multi-Ping Attendance Classification

Default session schedule uses 3 pings (`0`, `1`, `2`):

| Outcome | Rule |
| --- | --- |
| `review` | Any valid receipt carries an anomaly flag (`COUNTER_REGRESSION`, `LOW_RSSI`, `UNKNOWN_TAG`, `TIMING_ANOMALY`) |
| `present` | At least 2 valid distinct pings AND at least one is the first (`0`) or last (`total_pings - 1`) ping, with no review flags |
| `partial` | Exactly 1 valid ping (or >=2 interior-only pings without boundary ping) and no review flags |
| `absent` | Enrolled student with 0 valid pings at session close |

Manual overrides are stored in a dedicated `overrides` table with mandatory actor and reason, never altering raw `checkins`.

## 9. Explicit Finite State Machines

### Student Handshake FSM

`IDLE -> SCANNING -> CONNECTING -> READING_CERT -> SUBSCRIBING_RECEIPT -> READING_CHALLENGE -> SIGNING_CHECKIN -> WRITING_CHECKIN -> AWAITING_RECEIPT -> COMPLETED`

Any stage may transition to `FAILED_RETRYABLE` (triggers exponential backoff `2s, 4s, 8s + jitter`, returning to `SCANNING`) or `FAILED_TERMINAL` (returns to `IDLE` on reset).

### Host Session FSM

`CONFIGURED -> WINDOW_OPEN -> WINDOW_CLOSED -> WINDOW_OPEN | FINALIZED -> SYNCED`

`CHECKIN` payloads are accepted exclusively in `WINDOW_OPEN`.
