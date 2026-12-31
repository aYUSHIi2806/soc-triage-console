"""Read-only SOC investigation tools for the local Qwen agent (Day 2).

All tools are strictly read-only (SELECT queries + local JSON lookup).
No shell commands, no network calls, and no blocking/killing actions.
"""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path
from typing import Any, Callable

from app.database import PROJECT_ROOT, db_session

DEFAULT_REPUTATION_PATH = PROJECT_ROOT / "data" / "ip_reputation.json"
MAX_LIMIT = 25


def _clamp_limit(value: Any, default: int = 10, maximum: int = MAX_LIMIT) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return default
    return max(1, min(parsed, maximum))


def _truncate(text: str | None, max_len: int = 280) -> str:
    if not text:
        return ""
    if len(text) <= max_len:
        return text
    return text[:max_len] + "...[truncated]"


def _is_suspicious_powershell_sql(column: str) -> str:
    return (
        f"LOWER({column}) LIKE '%-encodedcommand%'"
        f" OR LOWER({column}) LIKE '%-enc %'"
        f" OR LOWER({column}) LIKE '%downloadstring%'"
        f" OR LOWER({column}) LIKE '%windowstyle hidden%'"
        f" OR LOWER({column}) LIKE '%net.webclient%'"
        f" OR LOWER({column}) LIKE '%frombase64string%'"
        f" OR LOWER({column}) LIKE '%invoke-expression%'"
        f" OR LOWER({column}) LIKE '%iex (%'"
    )


def _normalize_event_ids(raw_ids: Any) -> list[int]:
    if raw_ids is None:
        return []
    if isinstance(raw_ids, int):
        return [raw_ids]
    if isinstance(raw_ids, str):
        parts = [p.strip() for p in raw_ids.replace("[", "").replace("]", "").split(",")]
        return [int(p) for p in parts if p.isdigit()]
    if isinstance(raw_ids, (list, tuple, set)):
        out: list[int] = []
        for item in raw_ids:
            try:
                out.append(int(item))
            except (TypeError, ValueError):
                continue
        return out
    return []


def search_logs(
    host: str | None = None,
    username: str | None = None,
    src_ip: str | None = None,
    event_type: str | None = None,
    query: str | None = None,
    event_ids: list[int] | None = None,
    limit: int = 15,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Search normalized and raw events in SQLite (read-only).

    Supports:
    - Direct lookup by database `event_ids` (ideal for fetching exact alert evidence).
    - Comma-separated `event_type` (e.g. 'powershell_exec,process_create').
    - Multi-token `query` matching any token (OR) and ranking by match count descending.
    """
    safe_limit = _clamp_limit(limit, default=15, maximum=MAX_LIMIT)
    clauses: list[str] = []
    params: list[Any] = []
    score_expr = "0"
    score_params: list[Any] = []

    parsed_ids = _normalize_event_ids(event_ids)[:MAX_LIMIT]
    if parsed_ids:
        placeholders = ",".join("?" for _ in parsed_ids)
        clauses.append(f"id IN ({placeholders})")
        params.extend(parsed_ids)

    if host:
        clauses.append("host = ?")
        params.append(str(host))
    if username:
        clauses.append("username = ?")
        params.append(str(username))
    if src_ip:
        clauses.append("src_ip = ?")
        params.append(str(src_ip))
    if event_type:
        ev_types = [t.strip() for t in str(event_type).split(",") if t.strip()]
        if len(ev_types) == 1:
            clauses.append("event_type = ?")
            params.append(ev_types[0])
        elif ev_types:
            placeholders = ",".join("?" for _ in ev_types)
            clauses.append(f"event_type IN ({placeholders})")
            params.extend(ev_types)

    query_tokens: list[str] = []
    if query:
        raw_tokens = [tok.strip().lower() for tok in str(query).replace(",", " ").split() if tok.strip()]
        # Deduplicate while preserving order, cap at 8 tokens for fast SQL
        seen_tok: set[str] = set()
        for tok in raw_tokens:
            if tok not in seen_tok:
                seen_tok.add(tok)
                query_tokens.append(tok)
        query_tokens = query_tokens[:8]

        if len(query_tokens) == 1:
            clauses.append("LOWER(raw_log) LIKE ?")
            params.append(f"%{query_tokens[0]}%")
        elif query_tokens:
            or_parts = ["LOWER(raw_log) LIKE ?" for _ in query_tokens]
            clauses.append(f"({' OR '.join(or_parts)})")
            params.extend(f"%{tok}%" for tok in query_tokens)
            score_parts = ["(CASE WHEN LOWER(raw_log) LIKE ? THEN 1 ELSE 0 END)" for _ in query_tokens]
            score_expr = " + ".join(score_parts)
            score_params.extend(f"%{tok}%" for tok in query_tokens)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    order_sql = (
        f"ORDER BY ({score_expr}) DESC, timestamp ASC, id ASC"
        if score_params
        else "ORDER BY timestamp ASC, id ASC"
    )
    sql_params = [*params, *score_params, safe_limit]

    with db_session(db_path) as conn:
        rows = conn.execute(
            f"""
            SELECT id, timestamp, source_type, event_type, event_id,
                   host, username, src_ip, severity, raw_log
            FROM events
            {where_sql}
            {order_sql}
            LIMIT ?
            """,
            sql_params,
        ).fetchall()

    raw_max_len = 420 if parsed_ids else 260
    results = [
        {
            "event_db_id": int(r["id"]),
            "timestamp": r["timestamp"],
            "source_type": r["source_type"],
            "event_type": r["event_type"],
            "win_event_id": r["event_id"],
            "host": r["host"],
            "username": r["username"],
            "src_ip": r["src_ip"],
            "severity": r["severity"],
            "raw_log": _truncate(r["raw_log"], raw_max_len),
        }
        for r in rows
    ]
    returned_ids = [item["event_db_id"] for item in results]

    return {
        "tool": "search_logs",
        "filters": {
            "host": host,
            "username": username,
            "src_ip": src_ip,
            "event_type": event_type,
            "query": query,
            "event_ids": parsed_ids or None,
            "limit": safe_limit,
        },
        "count": len(results),
        "evidence_ids": returned_ids,
        "events": results,
    }


def lookup_ip_reputation(
    ip: str,
    db_path: Path | None = None,
    reputation_path: Path = DEFAULT_REPUTATION_PATH,
) -> dict[str, Any]:
    """Check an IP against the local offline reputation file and event history."""
    if not ip or not isinstance(ip, str):
        return {
            "tool": "lookup_ip_reputation",
            "ip": ip,
            "error": "A valid IP string is required.",
            "evidence_ids": [],
        }

    ip_clean = ip.strip()
    rep_data = {"exact_ips": {}, "subnets": []}
    if reputation_path.exists():
        rep_data = json.loads(reputation_path.read_text(encoding="utf-8"))

    reputation: dict[str, Any] = {
        "verdict": "unknown",
        "risk_score": 0,
        "category": "unclassified",
        "source": "local_threat_feed",
        "notes": "IP not found in local reputation dataset.",
    }

    exact = rep_data.get("exact_ips", {})
    if ip_clean in exact:
        reputation = dict(exact[ip_clean])
    else:
        try:
            addr = ipaddress.ip_address(ip_clean)
            for subnet in rep_data.get("subnets", []):
                net = ipaddress.ip_network(subnet["cidr"], strict=False)
                if addr in net:
                    reputation = {
                        k: v for k, v in subnet.items() if k != "cidr"
                    }
                    reputation["matched_subnet"] = subnet["cidr"]
                    break
        except ValueError:
            return {
                "tool": "lookup_ip_reputation",
                "ip": ip_clean,
                "error": f"Invalid IP address format: {ip_clean}",
                "evidence_ids": [],
            }

    suspicious_sql = _is_suspicious_powershell_sql("raw_log")
    with db_session(db_path) as conn:
        total_seen = conn.execute(
            "SELECT COUNT(*) FROM events WHERE src_ip = ?", (ip_clean,)
        ).fetchone()[0]
        rows = conn.execute(
            f"""
            SELECT id, timestamp, event_type, host, username, severity,
                   CASE WHEN ({suspicious_sql}) THEN 1 ELSE 0 END AS is_suspicious
            FROM events
            WHERE src_ip = ?
            ORDER BY
                is_suspicious DESC,
                CASE severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 ELSE 4 END,
                timestamp ASC,
                id ASC
            LIMIT 10
            """,
            (ip_clean,),
        ).fetchall()

    # Keep evidence_ids focused on elevated/suspicious events instead of noisy benign logons
    elevated_ids = [
        int(r["id"])
        for r in rows
        if r["is_suspicious"] == 1 or r["severity"] in ("critical", "high", "medium")
    ]
    evidence_ids = elevated_ids if elevated_ids else [int(r["id"]) for r in rows[:3]]
    sample_events = [
        {
            "event_db_id": int(r["id"]),
            "timestamp": r["timestamp"],
            "event_type": r["event_type"],
            "host": r["host"],
            "username": r["username"],
            "severity": r["severity"],
        }
        for r in rows
    ]

    return {
        "tool": "lookup_ip_reputation",
        "ip": ip_clean,
        "reputation": reputation,
        "seen_in_events": int(total_seen),
        "evidence_ids": evidence_ids,
        "sample_events": sample_events,
    }


def lookup_process_tree(
    host: str,
    username: str | None = None,
    start_time: str | None = None,
    end_time: str | None = None,
    limit: int = 20,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Return a chronological execution / privilege-change chain for a host (read-only)."""
    if not host:
        return {
            "tool": "lookup_process_tree",
            "host": host,
            "error": "A host name is required.",
            "evidence_ids": [],
        }

    safe_limit = _clamp_limit(limit, default=20, maximum=MAX_LIMIT)
    exec_types = ("process_create", "powershell_exec", "sudo_command", "user_created", "admin_group_add")
    placeholders = ",".join("?" for _ in exec_types)

    clauses = ["host = ?", f"event_type IN ({placeholders})"]
    params: list[Any] = [str(host), *exec_types]

    if username:
        clauses.append("(username = ? OR parsed_json LIKE ?)")
        params.append(str(username))
        params.append(f"%{username}%")
    if start_time:
        clauses.append("timestamp >= ?")
        params.append(str(start_time))
    if end_time:
        clauses.append("timestamp <= ?")
        params.append(str(end_time))

    params.append(safe_limit)

    suspicious_sql = _is_suspicious_powershell_sql("parsed_json")
    with db_session(db_path) as conn:
        rows = conn.execute(
            f"""
            SELECT id, timestamp, source_type, event_type, event_id,
                   host, username, severity, parsed_json
            FROM events
            WHERE {' AND '.join(clauses)}
            ORDER BY
                CASE
                    WHEN ({suspicious_sql}) THEN 0
                    WHEN severity = 'high' THEN 1
                    WHEN severity = 'medium' THEN 2
                    ELSE 3
                END,
                timestamp ASC,
                id ASC
            LIMIT ?
            """,
            params,
        ).fetchall()

    chain: list[dict[str, Any]] = []
    for r in rows:
        parsed = json.loads(r["parsed_json"])
        command = (
            parsed.get("command_line")
            or parsed.get("script_block")
            or parsed.get("command")
            or parsed.get("message")
            or ""
        )
        chain.append(
            {
                "event_db_id": int(r["id"]),
                "timestamp": r["timestamp"],
                "source_type": r["source_type"],
                "event_type": r["event_type"],
                "win_event_id": r["event_id"],
                "username": r["username"],
                "actor": parsed.get("actor"),
                "process_name": parsed.get("process_name"),
                "group_name": parsed.get("group_name"),
                "severity": r["severity"],
                "command_or_detail": _truncate(str(command), 420),
            }
        )

    chain.sort(key=lambda item: (item["timestamp"], item["event_db_id"]))
    evidence_ids = [item["event_db_id"] for item in chain]

    return {
        "tool": "lookup_process_tree",
        "host": str(host),
        "username": username,
        "count": len(chain),
        "evidence_ids": evidence_ids,
        "timeline": chain,
    }


def search_past_cases(
    rule_id: str | None = None,
    host: str | None = None,
    username: str | None = None,
    limit: int = 5,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Search previously created cases in SQLite matching rule, host, or user (read-only)."""
    safe_limit = _clamp_limit(limit, default=5, maximum=MAX_LIMIT)
    clauses: list[str] = []
    params: list[Any] = []

    if rule_id:
        clauses.append("a.rule_id = ?")
        params.append(str(rule_id))
    if host:
        clauses.append("a.host = ?")
        params.append(str(host))
    if username:
        clauses.append("a.username = ?")
        params.append(str(username))

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(safe_limit)

    with db_session(db_path) as conn:
        rows = conn.execute(
            f"""
            SELECT c.id AS case_id, c.alert_id, c.title, c.status, c.verdict,
                   c.close_reason, c.analyst_notes, c.created_at,
                   a.rule_id, a.host, a.username, a.severity
            FROM cases c
            JOIN alerts a ON a.id = c.alert_id
            {where_sql}
            ORDER BY c.created_at DESC, c.id DESC
            LIMIT ?
            """,
            params,
        ).fetchall()

    cases = [dict(r) for r in rows]
    return {
        "tool": "search_past_cases",
        "filters": {"rule_id": rule_id, "host": host, "username": username, "limit": safe_limit},
        "count": len(cases),
        "evidence_ids": [],
        "cases": cases,
    }


TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "search_logs",
            "description": "Search normalized and raw SOC events in SQLite (read-only). Pass event_ids to fetch exact alert evidence directly, or filter by host/username/src_ip/event_type/query.",
            "parameters": {
                "type": "object",
                "properties": {
                    "event_ids": {
                        "type": "array",
                        "items": {"type": "integer"},
                        "description": "Exact database event IDs to fetch directly (recommended for alert evidence).",
                    },
                    "host": {"type": "string", "description": "Hostname to filter by."},
                    "username": {"type": "string", "description": "Username to filter by."},
                    "src_ip": {"type": "string", "description": "Source IP address to filter by."},
                    "event_type": {
                        "type": "string",
                        "description": "Event type or comma-separated list (e.g. powershell_exec,process_create).",
                    },
                    "query": {"type": "string", "description": "Keyword(s) to match inside raw_log (space-separated tokens match any, ranked by hits)."},
                    "limit": {"type": "integer", "description": "Maximum events to return (1-25)."},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "lookup_ip_reputation",
            "description": "Look up an IP address in the local offline threat intelligence dataset and check how often it appears in events.",
            "parameters": {
                "type": "object",
                "properties": {
                    "ip": {"type": "string", "description": "IPv4/IPv6 address to look up."},
                },
                "required": ["ip"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "lookup_process_tree",
            "description": "Retrieve a chronological timeline of process execution, PowerShell scripts, sudo commands, and user/admin changes on a host.",
            "parameters": {
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "Hostname to inspect."},
                    "username": {"type": "string", "description": "Optional username filter."},
                    "start_time": {"type": "string", "description": "Optional ISO-8601 UTC start timestamp."},
                    "end_time": {"type": "string", "description": "Optional ISO-8601 UTC end timestamp."},
                    "limit": {"type": "integer", "description": "Maximum timeline entries (1-25)."},
                },
                "required": ["host"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "search_past_cases",
            "description": "Search previously created SOC cases for matching rule_id, host, or username.",
            "parameters": {
                "type": "object",
                "properties": {
                    "rule_id": {"type": "string", "description": "Detection rule ID (e.g. soc-rule-001)."},
                    "host": {"type": "string", "description": "Hostname to filter by."},
                    "username": {"type": "string", "description": "Username to filter by."},
                    "limit": {"type": "integer", "description": "Maximum past cases (1-25)."},
                },
            },
        },
    },
]

TOOL_REGISTRY: dict[str, Callable[..., dict[str, Any]]] = {
    "search_logs": search_logs,
    "lookup_ip_reputation": lookup_ip_reputation,
    "lookup_process_tree": lookup_process_tree,
    "search_past_cases": search_past_cases,
}


def execute_tool(
    tool_name: str,
    arguments: dict[str, Any] | None,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Safely execute an allowlisted read-only investigation tool."""
    fn = TOOL_REGISTRY.get(tool_name)
    if fn is None:
        return {
            "tool": tool_name,
            "error": f"Unknown or disallowed tool: {tool_name}",
            "evidence_ids": [],
        }

    args = dict(arguments) if isinstance(arguments, dict) else {}
    # Allowlist kwargs per function to prevent unexpected argument errors
    allowed_keys = {
        "search_logs": {"event_ids", "host", "username", "src_ip", "event_type", "query", "limit"},
        "lookup_ip_reputation": {"ip"},
        "lookup_process_tree": {"host", "username", "start_time", "end_time", "limit"},
        "search_past_cases": {"rule_id", "host", "username", "limit"},
    }
    filtered = {k: v for k, v in args.items() if k in allowed_keys[tool_name] and v is not None}

    try:
        return fn(**filtered, db_path=db_path)
    except Exception as exc:
        return {
            "tool": tool_name,
            "error": f"Tool execution error: {exc}",
            "evidence_ids": [],
        }
