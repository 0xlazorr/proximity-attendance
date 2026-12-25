# Proximity Attendance System (ATT1)

Offline-first Bluetooth Low Energy (BLE) cryptographic classroom attendance platform spanning protocol specification, cloud verification backend, ESP32 station C firmware, room calibration and hall load tooling, Android Kotlin client/host, and iOS Swift client.

## Architecture

Students walk into BLE range of a lecturer's Android phone or classroom ESP32 station and complete an interactive ECDSA P-256 challenge-response handshake over a live GATT connection. Students require no internet connection during class. Hosts verify signatures offline against a precomputed session roster, append raw signed check-ins to a SHA-256 hash-chained log, and return host-signed receipts. Lecturers upload batches later when online, and the backend re-verifies every host certificate, student signature, hash chain, and signed chain head from scratch.

```
proximity-attendance/
├── spec/          Frozen ATT1 wire specification, vector generator, golden test-vectors.json
├── backend/       FastAPI REST API, Postgres SQL migration, SQLite parity store, zero-trust verifier, reports
├── station/       ESP32 C core & NimBLE/mbedTLS firmware (explicit byte parser, CRC32 hash-chained flash log, RSSI hysteresis)
├── tools/         Stage 1 offline dev PKI CLI, Stage 3 5-phone RSSI calibrator, 300-student hall load simulator
├── android/       Kotlin Android protocol codec, Keystore P-256 crypto, serialized GATT queue, explicit FSM, hash-chained log
├── ios/           Swift Package with CryptoKit P-256 codec, explicit handshake FSM, and XCTest vector suite
└── docs/          Three-stage roadmap (P0-P9) and threat model / compliance baseline
```

## Protocol Invariants

- **Curve and signature encoding**: ECDSA P-256 (`secp256r1`) with SHA-256 and ASN.1 DER signatures (`<= 72` bytes), natively supported by both Android Keystore and Apple Secure Enclave.
- **MTU compatibility**: All wire payloads (`HOST_CERT <= 156 B`, `CHALLENGE <= 100 B`, `CHECKIN <= 109 B`, `RECEIPT <= 92 B`) fit within 180 bytes for iOS ~185-byte ATT MTU compatibility.
- **One-shot freshness**: Per-connection 16-byte CSPRNG host nonces expire after 20 seconds and are consumed on first check-in attempt; phone clocks are never trusted.
- **Session-scoped privacy**: `student_tag = SHA-256("TAG" || student_pubkey_65B || session_id_be4)[0..8]`.
- **Explicit byte parsing**: All C, Python, Kotlin, and Swift parsers validate message bounds first and read big-endian integers byte-by-byte without struct pointer casts.
- **Explicit Finite State Machines**: Session windows (`CONFIGURED -> WINDOW_OPEN <-> WINDOW_CLOSED -> FINALIZED -> SYNCED`), student handshakes, device enrollment (`UNENROLLED -> ACTIVE -> REVOKED`), and RSSI hysteresis transitions are modeled via explicit typed FSMs.

## Quick Verification

### 1. Regenerate and Verify Golden Protocol Vectors & Backend Suite

```bash
uv run --with cryptography --with fastapi --with httpx --with pytest \
  python spec/generate_vectors.py

uv run --with cryptography --with fastapi --with httpx --with pytest \
  pytest backend/tests tools/tests -v
```

### 2. Compile and Run ESP32 Station C Unit, Fuzz, Power-Loss, and Load Tests (ASan + UBSan)

```bash
make -C station test
```

### 3. Run Stage 3 Calibration and Hall Concurrency Tooling

```bash
python3 tools/load_simulator.py --students 300 --stations 3 --slots 3 --window 450
```

## Documentation

- [Protocol Specification](spec/protocol.md)
- [Stage-Gated Roadmap (P0-P9)](docs/roadmap.md)
- [Threat Model and Drills](docs/threat-model.md)
