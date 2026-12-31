"""Ingest raw Linux and Windows logs into SQLite without modifying raw files."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.database import PROJECT_ROOT, db_session, init_db

RAW_DIR = PROJECT_ROOT / "data" / "raw"
LINUX_LOG_PATH = RAW_DIR / "linux_auth.log"
WINDOWS_LOG_PATH = RAW_DIR / "windows_events.jsonl"

PRIVILEGED_GROUPS = {"sudo", "wheel", "administrators", "domain admins"}

SYSLOG_RE = re.compile(
    r"^(?P<timestamp>\S+)\s+(?P<host>\S+)\s+(?P<service>[^\[:]+)(?:\[\d+\])?:\s+(?P<message>.*)$"
)
SSH_FAILED_RE = re.compile(
    r"^Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
SSH_ACCEPTED_RE = re.compile(
    r"^Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
USERADD_RE = re.compile(
    r"^new user:\s+name=(?P<target>[^,\s]+).*?(?:by=(?P<actor>\S+))?"
)
USERMOD_RE = re.compile(
    r"^add '(?P<target>[^']+)' to group '(?P<group>[^']+)'(?:\s+by\s+'(?P<actor>[^']+)')?"
)
SUDO_RE = re.compile(r"^(?P<user>\S+)\s*:\s*.*COMMAND=(?P<cmd>.+)$")
CRON_RE = re.compile(r"^\((?P<user>[^)]+)\)\s+CMD\s+\((?P<cmd>.+)\)$")

WINDOWS_EVENT_MAP = {
    "4624": "logon_success",
    "4625": "logon_failed",
    "4634": "logoff",
    "4688": "process_create",
    "4104": "powershell_exec",
    "4720": "user_created",
    "4732": "group_change",
    "7036": "service_status",
}


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def make_event_uid(source_type: str, line_no: int, raw_line: str) -> str:
    digest = hashlib.sha256(f"{source_type}:{line_no}:{raw_line}".encode("utf-8")).hexdigest()
    return digest[:32]


def ensure_source(conn: Any, name: str, source_type: str, host: str, log_path: str) -> int:
    conn.execute(
        """
        INSERT OR IGNORE INTO sources (name, source_type, host, log_path, created_at)
        VALUES (?, ?, ?, ?, ?)
        """,
        (name, source_type, host, log_path, utc_now()),
    )
    row = conn.execute("SELECT id FROM sources WHERE name = ?", (name,)).fetchone()
    return int(row["id"])


def parse_linux_line(raw_line: str, line_no: int, source_id: int) -> tuple[Any, ...]:
    match = SYSLOG_RE.match(raw_line)
    if not match:
        parsed = {"raw_line_no": line_no, "parse_error": "syslog_mismatch"}
        return (
            source_id,
            make_event_uid("linux", line_no, raw_line),
            utc_now(),
            "linux",
            "unparsed",
            None,
            "unknown",
            None,
            None,
            "low",
            raw_line,
            json.dumps(parsed),
        )

    ts = match.group("timestamp")
    host = match.group("host")
    service = match.group("service").strip()
    message = match.group("message").strip()

    event_type = "other"
    username: str | None = None
    src_ip: str | None = None
    severity = "low"
    parsed: dict[str, Any] = {
        "raw_line_no": line_no,
        "service": service,
        "message": message,
    }

    if service == "sshd":
        if m := SSH_FAILED_RE.match(message):
            event_type = "ssh_failed"
            username = m.group("user")
            src_ip = m.group("ip")
            severity = "medium"
            parsed["port"] = int(m.group("port"))
        elif m := SSH_ACCEPTED_RE.match(message):
            event_type = "ssh_success"
            username = m.group("user")
            src_ip = m.group("ip")
            parsed["port"] = int(m.group("port"))
    elif service == "useradd":
        if m := USERADD_RE.match(message):
            event_type = "user_created"
            username = m.group("target")
            parsed["target_user"] = username
            parsed["actor"] = m.group("actor")
            severity = "medium"
    elif service == "usermod":
        if m := USERMOD_RE.match(message):
            group = m.group("group")
            username = m.group("target")
            parsed["target_user"] = username
            parsed["group_name"] = group
            parsed["actor"] = m.group("actor")
            if group.lower() in PRIVILEGED_GROUPS:
                event_type = "admin_group_add"
                severity = "high"
            else:
                event_type = "group_add"
                severity = "medium"
    elif service == "sudo":
        event_type = "sudo_command"
        if m := SUDO_RE.match(message):
            username = m.group("user")
            parsed["command"] = m.group("cmd").strip()
    elif service.upper() == "CRON":
        event_type = "cron_run"
        if m := CRON_RE.match(message):
            username = m.group("user")
            parsed["command"] = m.group("cmd").strip()
    elif service == "systemd":
        event_type = "service_status"

    return (
        source_id,
        make_event_uid("linux", line_no, raw_line),
        ts,
        "linux",
        event_type,
        None,
        host,
        username,
        src_ip,
        severity,
        raw_line,
        json.dumps(parsed),
    )


def parse_windows_line(raw_line: str, line_no: int, source_id: int) -> tuple[Any, ...]:
    obj = json.loads(raw_line)
    event_id = str(obj.get("event_id", ""))
    event_type = WINDOWS_EVENT_MAP.get(event_id, "other")
    ts = obj.get("timestamp", utc_now())
    host = obj.get("host", "unknown")
    actor = obj.get("username")
    target_user = obj.get("target_user")
    src_ip = obj.get("src_ip")
    if src_ip == "-":
        src_ip = None

    username = actor
    severity = "low"
    parsed = dict(obj)
    parsed["raw_line_no"] = line_no

    if event_id == "4625":
        severity = "medium"
    elif event_id == "4720":
        username = target_user or actor
        parsed["actor"] = actor
        severity = "medium"
    elif event_id == "4732":
        group_name = str(obj.get("group_name", ""))
        username = target_user or actor
        parsed["actor"] = actor
        if group_name.lower() in PRIVILEGED_GROUPS:
            event_type = "admin_group_add"
            severity = "high"
        else:
            event_type = "group_add"
            severity = "medium"
    elif event_id == "4104":
        severity = "low"

    return (
        source_id,
        make_event_uid("windows", line_no, raw_line),
        ts,
        "windows",
        event_type,
        event_id or None,
        host,
        username,
        src_ip,
        severity,
        raw_line,
        json.dumps(parsed),
    )


def ingest_logs(
    linux_path: Path = LINUX_LOG_PATH,
    windows_path: Path = WINDOWS_LOG_PATH,
    db_path: Path | None = None,
) -> dict[str, int]:
    """Load raw Linux and Windows log files into SQLite idempotently."""
    init_db(db_path)

    insert_sql = """
        INSERT OR IGNORE INTO events (
            source_id, event_uid, timestamp, source_type, event_type,
            event_id, host, username, src_ip, severity, raw_log, parsed_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """

    with db_session(db_path) as conn:
        linux_source_id = ensure_source(
            conn,
            name="linux-small-office-auth",
            source_type="linux",
            host="multi-linux-hosts",
            log_path="data/raw/linux_auth.log",
        )
        windows_source_id = ensure_source(
            conn,
            name="windows-small-office-sec",
            source_type="windows",
            host="multi-windows-hosts",
            log_path="data/raw/windows_events.jsonl",
        )

        before_total = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]

        linux_rows: list[tuple[Any, ...]] = []
        with linux_path.open("r", encoding="utf-8") as fh:
            for line_no, line in enumerate(fh, start=1):
                clean = line.rstrip("\r\n")
                if clean:
                    linux_rows.append(parse_linux_line(clean, line_no, linux_source_id))
        conn.executemany(insert_sql, linux_rows)

        windows_rows: list[tuple[Any, ...]] = []
        with windows_path.open("r", encoding="utf-8") as fh:
            for line_no, line in enumerate(fh, start=1):
                clean = line.rstrip("\r\n")
                if clean:
                    windows_rows.append(parse_windows_line(clean, line_no, windows_source_id))
        conn.executemany(insert_sql, windows_rows)

        after_total = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        linux_count = conn.execute(
            "SELECT COUNT(*) FROM events WHERE source_type = 'linux'"
        ).fetchone()[0]
        windows_count = conn.execute(
            "SELECT COUNT(*) FROM events WHERE source_type = 'windows'"
        ).fetchone()[0]

    return {
        "linux_lines_read": len(linux_rows),
        "windows_lines_read": len(windows_rows),
        "newly_inserted": after_total - before_total,
        "db_linux_events": linux_count,
        "db_windows_events": windows_count,
        "db_total_events": after_total,
    }


if __name__ == "__main__":
    stats = ingest_logs()
    print(json.dumps(stats, indent=2))
