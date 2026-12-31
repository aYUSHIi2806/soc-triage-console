"""Sigma-style YAML rule detection engine (read-only, Day 1)."""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import yaml

from app.database import PROJECT_ROOT, db_session, init_db

RULES_DIR = PROJECT_ROOT / "rules"


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_ts(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def make_alert_uid(rule_id: str, key: str) -> str:
    return hashlib.sha256(f"{rule_id}:{key}".encode("utf-8")).hexdigest()[:24]


def load_rules(rules_dir: Path = RULES_DIR) -> list[dict[str, Any]]:
    rules: list[dict[str, Any]] = []
    for path in sorted(rules_dir.glob("*.yml")):
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and "id" in data and "detection" in data:
            rules.append(data)
    return rules


def detect_sequence_threshold(conn: Any, rule: dict[str, Any]) -> list[dict[str, Any]]:
    det = rule["detection"]
    fail_type = det["failure_event_type"]
    success_type = det["success_event_type"]
    threshold = int(det.get("threshold", 5))
    window = timedelta(minutes=int(det.get("timeframe_minutes", 10)))

    rows = conn.execute(
        """
        SELECT id, timestamp, event_type, host, username, src_ip
        FROM events
        WHERE event_type IN (?, ?)
        ORDER BY timestamp ASC, id ASC
        """,
        (fail_type, success_type),
    ).fetchall()

    failures: dict[tuple[str | None, str | None, str | None], list[tuple[datetime, int, str]]] = (
        defaultdict(list)
    )
    alerts: list[dict[str, Any]] = []

    for row in rows:
        key = (row["host"], row["src_ip"], row["username"])
        ts = parse_ts(row["timestamp"])
        if row["event_type"] == fail_type:
            failures[key].append((ts, int(row["id"]), row["timestamp"]))
            continue

        # Keep only recent failures within the detection window
        recent = [item for item in failures[key] if ts - item[0] <= window]
        failures[key] = recent
        if len(recent) >= threshold:
            event_ids = [item[1] for item in recent] + [int(row["id"])]
            first_seen = recent[0][2]
            last_seen = row["timestamp"]
            host, src_ip, username = key
            alerts.append(
                {
                    "alert_uid": make_alert_uid(rule["id"], f"{host}|{src_ip}|{username}|{last_seen}"),
                    "rule_id": rule["id"],
                    "rule_title": rule["title"],
                    "severity": rule.get("level", "high"),
                    "host": host,
                    "username": username,
                    "src_ip": src_ip,
                    "first_seen": first_seen,
                    "last_seen": last_seen,
                    "event_count": len(event_ids),
                    "event_ids": event_ids,
                    "summary": (
                        f"{len(recent)} failed SSH logins followed by success "
                        f"for '{username}' from {src_ip} on {host}."
                    ),
                }
            )
            failures[key] = []

    return alerts


def detect_privileged_group_change(conn: Any, rule: dict[str, Any]) -> list[dict[str, Any]]:
    det = rule["detection"]
    group_event_type = det["event_type"]
    create_event_type = det.get("create_event_type", "user_created")
    priv_groups = {g.lower() for g in det.get("privileged_groups", [])}
    corr_window = timedelta(minutes=int(det.get("correlation_minutes", 15)))

    rows = conn.execute(
        """
        SELECT id, timestamp, source_type, event_type, host, username, src_ip, parsed_json
        FROM events
        WHERE event_type IN (?, ?)
        ORDER BY timestamp ASC, id ASC
        """,
        (create_event_type, group_event_type),
    ).fetchall()

    created_users: dict[tuple[str, str], tuple[datetime, int, str]] = {}
    alerts: list[dict[str, Any]] = []

    for row in rows:
        parsed = json.loads(row["parsed_json"])
        host = row["host"]
        target_user = parsed.get("target_user") or row["username"]
        if not target_user:
            continue
        ts = parse_ts(row["timestamp"])

        if row["event_type"] == create_event_type:
            created_users[(host, target_user)] = (ts, int(row["id"]), row["timestamp"])
            continue

        group_name = str(parsed.get("group_name", ""))
        if priv_groups and group_name.lower() not in priv_groups:
            continue

        event_ids = [int(row["id"])]
        first_seen = row["timestamp"]
        last_seen = row["timestamp"]

        prev = created_users.get((host, target_user))
        if prev and (ts - prev[0]) <= corr_window:
            event_ids.insert(0, prev[1])
            first_seen = prev[2]

        actor = parsed.get("actor") or "unknown"
        alerts.append(
            {
                "alert_uid": make_alert_uid(
                    rule["id"], f"{host}|{target_user}|{group_name}|{last_seen}"
                ),
                "rule_id": rule["id"],
                "rule_title": rule["title"],
                "severity": rule.get("level", "high"),
                "host": host,
                "username": target_user,
                "src_ip": row["src_ip"],
                "first_seen": first_seen,
                "last_seen": last_seen,
                "event_count": len(event_ids),
                "event_ids": event_ids,
                "summary": (
                    f"User '{target_user}' added to privileged group '{group_name}' "
                    f"on {host} ({row['source_type']}) by {actor}."
                ),
            }
        )

    return alerts


def detect_keyword_match(conn: Any, rule: dict[str, Any]) -> list[dict[str, Any]]:
    det = rule["detection"]
    source_type = det.get("source_type", "windows")
    event_types = det.get("event_types", [])
    keywords = [k.lower() for k in det.get("keywords", [])]
    group_window = timedelta(minutes=int(det.get("group_by_minutes", 10)))

    placeholders = ",".join("?" for _ in event_types)
    rows = conn.execute(
        f"""
        SELECT id, timestamp, host, username, src_ip, event_id, parsed_json
        FROM events
        WHERE source_type = ? AND event_type IN ({placeholders})
        ORDER BY timestamp ASC, id ASC
        """,
        (source_type, *event_types),
    ).fetchall()

    grouped: dict[tuple[str | None, str | None], list[dict[str, Any]]] = defaultdict(list)

    for row in rows:
        parsed = json.loads(row["parsed_json"])
        searchable = " ".join(
            str(parsed.get(field, ""))
            for field in ("command_line", "script_block", "process_name", "message")
        ).lower()
        hits = [kw for kw in keywords if kw in searchable]
        if not hits:
            continue

        grouped[(row["host"], row["username"])].append(
            {
                "id": int(row["id"]),
                "ts": parse_ts(row["timestamp"]),
                "timestamp": row["timestamp"],
                "src_ip": row["src_ip"],
                "hits": hits,
            }
        )

    alerts: list[dict[str, Any]] = []
    for (host, username), items in grouped.items():
        # Split into clusters separated by group_window
        clusters: list[list[dict[str, Any]]] = []
        for item in items:
            if not clusters or (item["ts"] - clusters[-1][-1]["ts"]) > group_window:
                clusters.append([item])
            else:
                clusters[-1].append(item)

        for cluster in clusters:
            event_ids = [item["id"] for item in cluster]
            first_seen = cluster[0]["timestamp"]
            last_seen = cluster[-1]["timestamp"]
            src_ip = next((item["src_ip"] for item in cluster if item["src_ip"]), None)
            all_hits = sorted({kw for item in cluster for kw in item["hits"]})
            alerts.append(
                {
                    "alert_uid": make_alert_uid(rule["id"], f"{host}|{username}|{first_seen}"),
                    "rule_id": rule["id"],
                    "rule_title": rule["title"],
                    "severity": rule.get("level", "high"),
                    "host": host,
                    "username": username,
                    "src_ip": src_ip,
                    "first_seen": first_seen,
                    "last_seen": last_seen,
                    "event_count": len(event_ids),
                    "event_ids": event_ids,
                    "summary": (
                        f"Suspicious PowerShell activity on {host} by '{username}' "
                        f"matching: {', '.join(all_hits)}."
                    ),
                }
            )

    return alerts


def run_detection(rules_dir: Path = RULES_DIR, db_path: Path | None = None) -> dict[str, Any]:
    """Evaluate all Sigma-style YAML rules and store new alerts in SQLite."""
    init_db(db_path)
    rules = load_rules(rules_dir)
    raised: list[dict[str, Any]] = []

    with db_session(db_path) as conn:
        for rule in rules:
            det_type = rule["detection"].get("type")
            if det_type == "sequence_threshold":
                raised.extend(detect_sequence_threshold(conn, rule))
            elif det_type == "privileged_group_change":
                raised.extend(detect_privileged_group_change(conn, rule))
            elif det_type == "keyword_match":
                raised.extend(detect_keyword_match(conn, rule))

        before_count = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        now = utc_now()
        for alert in raised:
            conn.execute(
                """
                INSERT OR IGNORE INTO alerts (
                    alert_uid, rule_id, rule_title, severity, status,
                    host, username, src_ip, first_seen, last_seen,
                    event_count, event_ids_json, summary, created_at
                ) VALUES (?, ?, ?, ?, 'open', ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert["alert_uid"],
                    alert["rule_id"],
                    alert["rule_title"],
                    alert["severity"],
                    alert["host"],
                    alert["username"],
                    alert["src_ip"],
                    alert["first_seen"],
                    alert["last_seen"],
                    alert["event_count"],
                    json.dumps(alert["event_ids"]),
                    alert["summary"],
                    now,
                ),
            )
        after_count = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]

    return {
        "rules_loaded": len(rules),
        "alerts_matched": len(raised),
        "newly_inserted": after_count - before_count,
        "total_alerts": after_count,
    }


if __name__ == "__main__":
    print(json.dumps(run_detection(), indent=2))
