"""Day 3 backend helpers for alert queue, case details, timeline, evidence, verdicts, and comments."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.database import db_session, init_db

VALID_SEVERITIES = ("critical", "high", "medium", "low")
VALID_ALERT_STATUSES = ("open", "in_review", "closed")
VALID_CASE_STATUSES = ("open", "investigating", "closed")
VALID_VERDICTS = ("true_positive", "false_positive", "benign_suspicious", "unknown")

CASE_TO_ALERT_STATUS = {
    "open": "open",
    "investigating": "in_review",
    "closed": "closed",
}

VERDICT_LABELS = {
    "true_positive": "True Positive",
    "false_positive": "False Positive",
    "benign_suspicious": "Benign (Suspicious)",
    "unknown": "Unknown / Needs Review",
}

CLOSE_REASON_SUGGESTIONS = [
    "Confirmed malicious — escalated for manual remediation",
    "Authorized IT / admin activity verified",
    "Benign test or expected operational noise",
    "False positive — detection rule needs tuning",
    "Duplicate alert linked to another case",
]

SEVERITY_ORDER_SQL = """
    CASE a.severity
        WHEN 'critical' THEN 1
        WHEN 'high' THEN 2
        WHEN 'medium' THEN 3
        ELSE 4
    END
"""


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _safe_json_list(raw: str | None) -> list[Any]:
    if not raw:
        return []
    try:
        data = json.loads(raw)
        return data if isinstance(data, list) else []
    except json.JSONDecodeError:
        return []


def _safe_json_dict(raw: str | None) -> dict[str, Any]:
    if not raw:
        return {}
    try:
        data = json.loads(raw)
        return data if isinstance(data, dict) else {}
    except json.JSONDecodeError:
        return {}


def make_comment_key(case_id: int, author: str, body: str) -> str:
    norm_author = " ".join(author.strip().lower().split())
    norm_body = " ".join(body.strip().lower().split())
    return hashlib.sha256(f"{case_id}:{norm_author}:{norm_body}".encode("utf-8")).hexdigest()[:32]


def list_alert_queue(
    severity: str | None = None,
    status: str | None = None,
    q: str | None = None,
    db_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Return enriched alert queue rows joined with their case and latest AI run."""
    init_db(db_path)
    clauses: list[str] = []
    params: list[Any] = []

    if severity and severity.lower() in VALID_SEVERITIES:
        clauses.append("a.severity = ?")
        params.append(severity.lower())

    if status and status.lower() in VALID_ALERT_STATUSES:
        clauses.append("a.status = ?")
        params.append(status.lower())

    if q and q.strip():
        like = f"%{q.strip().lower()}%"
        clauses.append(
            "(LOWER(a.rule_id) LIKE ? OR LOWER(a.rule_title) LIKE ? "
            "OR LOWER(COALESCE(a.host, '')) LIKE ? "
            "OR LOWER(COALESCE(a.username, '')) LIKE ? "
            "OR LOWER(COALESCE(a.src_ip, '')) LIKE ? "
            "OR LOWER(a.summary) LIKE ?)"
        )
        params.extend([like] * 6)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""

    with db_session(db_path) as conn:
        rows = conn.execute(
            f"""
            SELECT
                a.*,
                c.id AS case_id,
                c.status AS case_status,
                c.verdict AS case_verdict,
                c.close_reason AS case_close_reason,
                c.updated_at AS case_updated_at,
                (SELECT COUNT(*) FROM case_comments cc WHERE cc.case_id = c.id) AS comment_count,
                r.id AS latest_run_id,
                r.status AS latest_run_status,
                r.model_name AS latest_model_name,
                r.duration_ms AS latest_run_duration_ms,
                r.evidence_ids_json AS latest_evidence_ids_json,
                r.created_at AS latest_run_at
            FROM alerts a
            LEFT JOIN cases c ON c.id = (
                SELECT c2.id FROM cases c2 WHERE c2.alert_id = a.id ORDER BY c2.id ASC LIMIT 1
            )
            LEFT JOIN agent_runs r ON r.id = (
                SELECT r2.id FROM agent_runs r2 WHERE r2.alert_id = a.id ORDER BY r2.id DESC LIMIT 1
            )
            {where_sql}
            ORDER BY {SEVERITY_ORDER_SQL}, a.last_seen DESC, a.id DESC
            """,
            params,
        ).fetchall()

    queue: list[dict[str, Any]] = []
    for row in rows:
        item = dict(row)
        alert_eids = [int(x) for x in _safe_json_list(item.pop("event_ids_json", "[]")) if str(x).isdigit()]
        run_eids = [int(x) for x in _safe_json_list(item.pop("latest_evidence_ids_json", "[]")) if str(x).isdigit()]
        item["event_ids"] = alert_eids
        item["evidence_count"] = len(set(alert_eids) | set(run_eids))
        item["verdict_label"] = VERDICT_LABELS.get(item["case_verdict"] or "", None)
        queue.append(item)
    return queue


def create_or_get_case_for_alert(alert_id: int, db_path: Path | None = None) -> int:
    """Ensure a case exists for an alert (idempotent)."""
    init_db(db_path)
    now = utc_now()
    with db_session(db_path) as conn:
        alert = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if alert is None:
            raise ValueError(f"Alert #{alert_id} not found.")

        existing = conn.execute(
            "SELECT id FROM cases WHERE alert_id = ? ORDER BY id ASC LIMIT 1",
            (alert_id,),
        ).fetchone()
        if existing is not None:
            return int(existing["id"])

        title = f"[{alert['severity'].upper()}] {alert['rule_title']} ({alert['host'] or 'unknown'})"
        cursor = conn.execute(
            """
            INSERT INTO cases (
                alert_id, title, status, verdict, close_reason,
                analyst_notes, created_at, updated_at
            ) VALUES (?, ?, 'open', NULL, NULL, ?, ?, ?)
            """,
            (
                alert_id,
                title,
                f"Opened from alert #{alert_id}. {alert['summary']}",
                now,
                now,
            ),
        )
        return int(cursor.lastrowid)


def get_case_detail(case_id: int, db_path: Path | None = None) -> dict[str, Any] | None:
    """Load complete case details: alert, AI runs, timeline, raw evidence, missing IDs, comments."""
    init_db(db_path)
    with db_session(db_path) as conn:
        case_row = conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
        if case_row is None:
            return None

        case = dict(case_row)
        alert_row = conn.execute("SELECT * FROM alerts WHERE id = ?", (case["alert_id"],)).fetchone()
        if alert_row is None:
            return None

        alert = dict(alert_row)
        alert_event_ids = sorted(
            {int(x) for x in _safe_json_list(alert.pop("event_ids_json", "[]")) if str(x).isdigit()}
        )
        alert["event_ids"] = alert_event_ids

        run_rows = conn.execute(
            "SELECT * FROM agent_runs WHERE alert_id = ? ORDER BY id DESC",
            (alert["id"],),
        ).fetchall()
        agent_runs: list[dict[str, Any]] = []
        agent_evidence_ids: set[int] = set()
        for rr in run_rows:
            run_dict = dict(rr)
            run_dict["tool_calls"] = _safe_json_list(run_dict.pop("tool_calls_json", "[]"))
            eids = sorted(
                {int(x) for x in _safe_json_list(run_dict.pop("evidence_ids_json", "[]")) if str(x).isdigit()}
            )
            run_dict["evidence_ids"] = eids
            agent_runs.append(run_dict)

        latest_run = agent_runs[0] if agent_runs else None
        if latest_run is not None:
            agent_evidence_ids.update(latest_run["evidence_ids"])

        all_referenced_ids = sorted(set(alert_event_ids) | agent_evidence_ids)
        events: list[dict[str, Any]] = []
        found_ids: set[int] = set()

        if all_referenced_ids:
            placeholders = ",".join("?" for _ in all_referenced_ids)
            ev_rows = conn.execute(
                f"""
                SELECT id, source_id, timestamp, source_type, event_type,
                       event_id, host, username, src_ip, severity, raw_log, parsed_json
                FROM events
                WHERE id IN ({placeholders})
                ORDER BY timestamp ASC, id ASC
                """,
                all_referenced_ids,
            ).fetchall()
            alert_id_set = set(alert_event_ids)
            for er in ev_rows:
                eid = int(er["id"])
                found_ids.add(eid)
                parsed = _safe_json_dict(er["parsed_json"])
                origin = "alert" if eid in alert_id_set else "agent"
                detail = (
                    parsed.get("command_line")
                    or parsed.get("script_block")
                    or parsed.get("command")
                    or parsed.get("message")
                    or er["raw_log"]
                )
                events.append(
                    {
                        "id": eid,
                        "source_id": int(er["source_id"]),
                        "timestamp": er["timestamp"],
                        "source_type": er["source_type"],
                        "event_type": er["event_type"],
                        "win_event_id": er["event_id"],
                        "host": er["host"],
                        "username": er["username"],
                        "src_ip": er["src_ip"],
                        "severity": er["severity"],
                        "raw_line_no": parsed.get("raw_line_no"),
                        "detail": str(detail),
                        "raw_log": er["raw_log"],
                        "origin": origin,
                    }
                )

        missing_evidence_ids = sorted(set(all_referenced_ids) - found_ids)

        comment_rows = conn.execute(
            """
            SELECT id, case_id, author, body, created_at
            FROM case_comments
            WHERE case_id = ?
            ORDER BY created_at ASC, id ASC
            """,
            (case_id,),
        ).fetchall()
        comments = [dict(cr) for cr in comment_rows]

    case["verdict_label"] = VERDICT_LABELS.get(case["verdict"] or "", None)
    return {
        "case": case,
        "alert": alert,
        "latest_run": latest_run,
        "agent_runs": agent_runs,
        "timeline": events,
        "evidence": events,
        "all_evidence_ids": all_referenced_ids,
        "missing_evidence_ids": missing_evidence_ids,
        "comments": comments,
    }


def update_case_triage(
    case_id: int,
    status: str,
    verdict: str | None = None,
    close_reason: str | None = None,
    analyst_notes: str | None = None,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Update analyst verdict, case status, and closing reason, syncing alert.status atomically."""
    init_db(db_path)
    norm_status = (status or "").strip().lower()
    if norm_status not in VALID_CASE_STATUSES:
        raise ValueError(f"Invalid case status '{status}'. Allowed: {', '.join(VALID_CASE_STATUSES)}.")

    norm_verdict: str | None = None
    if verdict and verdict.strip():
        candidate = verdict.strip().lower()
        if candidate not in VALID_VERDICTS:
            raise ValueError(f"Invalid verdict '{verdict}'. Allowed: {', '.join(VALID_VERDICTS)}.")
        norm_verdict = candidate

    clean_reason = close_reason.strip() if close_reason and close_reason.strip() else None
    clean_notes = analyst_notes.strip() if analyst_notes and analyst_notes.strip() else None

    if norm_status == "closed":
        if not norm_verdict:
            raise ValueError("A verdict is required before closing a case.")
        if not clean_reason:
            raise ValueError("A closing reason is required before closing a case.")
    else:
        # Reopening clears any stale close reason so status and reason never contradict
        clean_reason = None

    now = utc_now()
    with db_session(db_path) as conn:
        case_row = conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
        if case_row is None:
            raise LookupError(f"Case #{case_id} not found.")

        alert_status = CASE_TO_ALERT_STATUS[norm_status]
        updated_notes = clean_notes if clean_notes is not None else case_row["analyst_notes"]

        conn.execute(
            """
            UPDATE cases
            SET status = ?, verdict = ?, close_reason = ?, analyst_notes = ?, updated_at = ?
            WHERE id = ?
            """,
            (norm_status, norm_verdict, clean_reason, updated_notes, now, case_id),
        )
        conn.execute(
            "UPDATE alerts SET status = ? WHERE id = ?",
            (alert_status, int(case_row["alert_id"])),
        )

        refreshed = dict(conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone())
        refreshed["alert_status"] = alert_status
        refreshed["verdict_label"] = VERDICT_LABELS.get(refreshed["verdict"] or "", None)
        return refreshed


def add_case_comment(
    case_id: int,
    body: str,
    author: str = "analyst",
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Append an analyst comment to a case, preventing exact duplicate submissions."""
    init_db(db_path)
    clean_body = (body or "").strip()
    clean_author = (author or "analyst").strip() or "analyst"

    if not clean_body:
        raise ValueError("Comment text cannot be empty.")
    if len(clean_body) > 2000:
        raise ValueError("Comment text must be 2,000 characters or fewer.")
    if len(clean_author) > 64:
        clean_author = clean_author[:64]

    comment_key = make_comment_key(case_id, clean_author, clean_body)
    now = utc_now()

    with db_session(db_path) as conn:
        exists_case = conn.execute("SELECT id FROM cases WHERE id = ?", (case_id,)).fetchone()
        if exists_case is None:
            raise LookupError(f"Case #{case_id} not found.")

        existing = conn.execute(
            "SELECT id, case_id, author, body, created_at FROM case_comments WHERE comment_key = ?",
            (comment_key,),
        ).fetchone()
        if existing is not None:
            return {
                "created": False,
                "duplicate": True,
                "comment": dict(existing),
            }

        cursor = conn.execute(
            """
            INSERT INTO case_comments (case_id, author, body, comment_key, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (case_id, clean_author, clean_body, comment_key, now),
        )
        conn.execute("UPDATE cases SET updated_at = ? WHERE id = ?", (now, case_id))
        created_row = conn.execute(
            "SELECT id, case_id, author, body, created_at FROM case_comments WHERE id = ?",
            (int(cursor.lastrowid),),
        ).fetchone()
        return {
            "created": True,
            "duplicate": False,
            "comment": dict(created_row),
        }
