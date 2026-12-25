# Three-Stage Implementation Roadmap (Phases P0-P9)

Proximity Attendance separates delivery into three complexity stages so BLE reliability and wire compatibility are proven before scaling to cloud infrastructure and ESP32 hall deployments.

| Stage | Phases | Directories | Primary Goal | Exit Gate |
| --- | --- | --- | --- | --- |
| Stage 1 (Low) | P0-P3 | `spec/`, `android/`, `tools/dev_pki.py` | Prove real-room Android BLE reliability, ECDSA P-256 handshake, local hash-chained log, and student receipts without a backend | 50-connection reliability benchmark, all tamper drills rejected, `/spec/test-vectors.json` frozen |
| Stage 2 (Medium) | P4-P5 | `ios/`, `backend/` | Add iOS Secure Enclave student client, institutional SSO enrollment + attestation, Postgres/REST backend, idempotent sync, overrides, and CSV reports | Android + iOS check in against shared vectors; server rejects tampered batches and handles duplicate sync idempotently |
| Stage 3 (High) | P6-P9 | `station/`, `tools/calibrate_rssi.py`, `tools/load_simulator.py` | Add ESP32 NimBLE stations with trusted host RSSI, CRC32 flash logs, 5-phone room calibration, multi-station merging, walk-up mode, hardening drills, and hall pilot | >= 98% ping check-in rate, p50 < 3 s / p95 < 15 s, < 2% false absences, 0 forwarded-data false presences, < 3% phone battery impact |

## Pilot Target Metrics (Phase P9)

| Metric | Initial Target |
| --- | --- |
| Check-in success rate within a ping window | >= 98% of physically present students |
| Time to receipt (p50 / p95) | < 3 s / < 15 s at target class size |
| False absences after manual review | < 2% |
| False presences in forwarded-data drills | 0 |
| Battery impact on student phone per class | < 3% |
