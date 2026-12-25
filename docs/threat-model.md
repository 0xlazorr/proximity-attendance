# Threat Model, Cheating Drills, and Privacy Baseline

## Threat Matrix

| Threat | Defense | Residual Risk |
| --- | --- | --- |
| Remote student receives forwarded broadcast bytes over chat | Interactive BLE GATT connection with 20 s one-shot CSPRNG host nonce | Physical BLE radio relay hardware inside room |
| Replaying an earlier `CHECKIN` payload | One-shot nonce invalidated immediately on consumption + `ATT1-CHECKIN` domain separation | None known |
| Phone clock manipulation | Host measures elapsed time against its own nonce issuance; student clock is unused | None |
| Host edits or deletes records after class | Student ECDSA P-256 signatures inside SHA-256 hash chain, host-signed chain heads, and independent student receipt appeals | Lecturer collusion with students |
| Rogue host harvesting signatures | Offline `HOST_CERT` verification against embedded root public key; signatures bind `session_id` and `host_nonce` | Low |
| Sniffer tracking students across days | Session-scoped pseudonym `SHA-256("TAG" \|\| pubkey \|\| session_id)[0..8]`; no names on air | Sniffer can still count active devices |
| One phone signing for multiple accounts | One active device per student unique constraint + OS attestation (Play Integrity / App Attest) | Compromised rooted/jailbroken devices |
| Student lending physical phone to a friend | 3-ping schedule, monotonic counter regression flags, optional strict biometric signing, anomaly review queue | Determined pair physically handing off unlocked device |
| Corridor or adjacent-room check-in | Calibrated range profiles (`tight`/`classroom`/`hall`), ESP32 host-measured connection RSSI, median+hysteresis filtering, low-RSSI review flags | Medium in overly wide profiles |
| Connection flooding against host | Early roster lookup, 3-7 slot cap, 5 s idle drop, advertisement busy flag | Physical 2.4 GHz RF jamming |

## Mandatory Phase P8 Drills

1. **Cheating drills**: corridor check-in attempt, forwarded `CHALLENGE` bytes over chat, replayed `CHECKIN`, rogue `HOST_CERT`, revoked student device key, and counter regression tampering.
2. **Failure drills**: ESP32 power cut mid-ping (CRC32 flash log recovery), student Bluetooth toggle mid-handshake, app kill mid-write (idempotent `OK_DUPLICATE` retry), and interrupted lecturer upload (idempotent `/sync` resume).

## Privacy Baseline

- Collect only institution ID, device public key, and signed check-in records.
- Collect zero GPS coordinates, zero contact lists, and zero persistent BLE MAC addresses.
- Store manual overrides in a dedicated `overrides` table with mandatory actor and reason, clearly marked in exported attendance reports.
