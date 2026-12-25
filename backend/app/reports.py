"""Attendance computation, override transparency, and CSV/text report generation."""

from __future__ import annotations

import csv
import io
from typing import Any, Dict, List

from app.protocol import classify_attendance
from app.storage import AttendanceStore


def compute_session_report(store: AttendanceStore, session_id: int) -> Dict[str, Any]:
    sess = store.get_session(session_id)
    if not sess:
        raise KeyError(f"session {session_id} not found")

    roster = store.get_enrolled_active_roster(sess["course_id"])
    checkins = store.list_checkins(session_id)
    overrides = store.list_overrides(session_id)

    checkins_by_user: Dict[int, List[Dict[str, Any]]] = {}
    unknown_checkins: List[Dict[str, Any]] = []
    for ci in checkins:
        uid = ci["user_id"]
        if uid is None:
            unknown_checkins.append(ci)
        else:
            checkins_by_user.setdefault(uid, []).append(ci)

    latest_override_by_user: Dict[int, Dict[str, Any]] = {}
    for ov in overrides:
        latest_override_by_user[ov["user_id"]] = ov

    entries: List[Dict[str, Any]] = []
    counts = {"present": 0, "partial": 0, "absent": 0, "review": 0}

    for student in roster:
        uid = student["user_id"]
        u_checkins = checkins_by_user.get(uid, [])
        pings = sorted({c["ping_index"] for c in u_checkins})
        flags = [c["flags"] for c in u_checkins]
        computed_status = classify_attendance(pings, flags, total_pings=sess["total_pings"])

        override = latest_override_by_user.get(uid)
        final_status = override["new_status"] if override else computed_status
        override_applied = override is not None

        counts[final_status] = counts.get(final_status, 0) + 1
        entries.append(
            {
                "user_id": uid,
                "institution_id": student["institution_id"],
                "display_name": student["display_name"],
                "valid_pings": pings,
                "ping_count": len(pings),
                "computed_status": computed_status,
                "status": final_status,
                "override_applied": override_applied,
                "override_reason": override["reason"] if override else None,
            }
        )

    store.save_attendance_rows(session_id, entries)
    return {
        "session_id": session_id,
        "course_id": sess["course_id"],
        "range_profile": sess["range_profile"],
        "total_pings": sess["total_pings"],
        "summary": counts,
        "unknown_count": len(unknown_checkins),
        "students": entries,
    }


def render_report_csv(report: Dict[str, Any]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "institution_id",
            "display_name",
            "valid_pings",
            "computed_status",
            "final_status",
            "override_applied",
            "override_reason",
        ]
    )
    for item in report["students"]:
        writer.writerow(
            [
                item["institution_id"],
                item["display_name"],
                ",".join(str(p) for p in item["valid_pings"]),
                item["computed_status"],
                item["status"],
                "yes" if item["override_applied"] else "no",
                item["override_reason"] or "",
            ]
        )
    return buf.getvalue()
