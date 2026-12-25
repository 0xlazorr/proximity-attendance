"""Stage 1 offline development PKI and test roster CLI.

Generates local dev P-256 root/host/student keys, signs offline HOST_CERT blobs
using the exact ATT1 wire format, and produces precomputed student_tag rosters
for real-room Stage 1 Android experiments without requiring a cloud backend.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Dict

from cryptography.hazmat.primitives import serialization

BACKEND_DIR = Path(__file__).resolve().parent.parent / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.protocol import HostCert, compute_student_tag, generate_p256_keypair  # noqa: E402


def _write_private_pem(path: Path, key) -> None:
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(pem)
    except Exception:
        os.close(fd)
        raise


def generate_dev_bundle(
    out_dir: Path,
    session_id: int,
    course_id: int,
    host_id: int,
    student_count: int = 5,
    validity_hours: int = 24,
) -> Dict[str, object]:
    out_dir.mkdir(parents=True, exist_ok=True)
    root_key, root_pub = generate_p256_keypair()
    host_key, host_pub = generate_p256_keypair()

    now = int(time.time())
    cert = HostCert.create(
        root_key,
        host_id=host_id,
        course_id=course_id,
        valid_from=now - 60,
        valid_to=now + validity_hours * 3600,
        host_pubkey=host_pub,
    )

    _write_private_pem(out_dir / "dev_root.key", root_key)
    _write_private_pem(out_dir / "dev_host.key", host_key)

    students = []
    for idx in range(1, student_count + 1):
        skey, spub = generate_p256_keypair()
        tag = compute_student_tag(spub, session_id)
        _write_private_pem(out_dir / f"student_{idx:02d}.key", skey)
        students.append(
            {
                "student_id": f"DEV-STU-{idx:03d}",
                "public_key_hex": spub.hex(),
                "student_tag_hex": tag.hex(),
            }
        )

    bundle = {
        "session_id": session_id,
        "course_id": course_id,
        "host_id": host_id,
        "root_pubkey_hex": root_pub.hex(),
        "host_pubkey_hex": host_pub.hex(),
        "host_cert_hex": cert.raw.hex(),
        "roster": students,
    }
    (out_dir / "stage1_roster.json").write_text(json.dumps(bundle, indent=2) + "\n", encoding="utf-8")
    return bundle


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate Stage 1 offline dev PKI and roster bundle")
    parser.add_argument("--out", type=Path, required=True, help="Output directory")
    parser.add_argument("--session-id", type=int, default=1001)
    parser.add_argument("--course-id", type=int, default=101)
    parser.add_argument("--host-id", type=int, default=1)
    parser.add_argument("--students", type=int, default=5)
    args = parser.parse_args(argv)

    bundle = generate_dev_bundle(args.out, args.session_id, args.course_id, args.host_id, args.students)
    print(f"Generated Stage 1 bundle with {len(bundle['roster'])} students at {args.out / 'stage1_roster.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
