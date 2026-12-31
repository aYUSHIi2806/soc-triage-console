"""Local Ollama (qwen3.5:4b) SOC triage agent with guardrails and fallback (Day 2).

Features:
- Uses 4 strictly read-only investigation tools from app.tools
- Enforces max tool-call limits and overall wall-clock timeouts
- Saves complete tool-call trace and verified evidence event IDs to agent_runs
- Always ensures a row exists in cases (idempotent), even on model failure/timeout
- Strictly read-only: never blocks IPs, kills processes, or modifies hosts
"""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.ai_config import get_active_ai_config
from app.database import db_session, init_db
from app.tools import TOOL_SCHEMAS, execute_tool

DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434"
DEFAULT_MODEL = "qwen3.5:4b"
DEFAULT_MAX_TOOL_CALLS = 6
DEFAULT_TIMEOUT_SECONDS = 180.0
DEFAULT_HTTP_TIMEOUT_SECONDS = 180.0
DEFAULT_KEEP_ALIVE = "10m"
DEFAULT_NUM_CTX = 3072
DEFAULT_NUM_PREDICT = 256

SYSTEM_PROMPT = (
    "You are a Tier-1 SOC triage assistant. Use only the provided read-only tools. "
    "Never propose blocking, killing, or deleting. "
    "Batch your tool calls in the first turn: use search_logs(event_ids=[...]) for exact alert events, "
    "lookup_ip_reputation if Source IP is present, lookup_process_tree for host context, and search_past_cases. "
    "After tool results arrive, reply immediately with a concise 3-4 sentence summary citing event IDs, "
    "IP reputation/process context, and one recommended human check."
)


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class AgentConfig:
    provider: str = "ollama"
    ollama_base_url: str = DEFAULT_OLLAMA_URL
    model_name: str = DEFAULT_MODEL
    api_key: str = ""
    max_tool_calls: int = DEFAULT_MAX_TOOL_CALLS
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    http_timeout_seconds: float = DEFAULT_HTTP_TIMEOUT_SECONDS
    keep_alive: str = DEFAULT_KEEP_ALIVE
    num_ctx: int = DEFAULT_NUM_CTX
    num_predict: int = DEFAULT_NUM_PREDICT
    disable_ollama: bool = False

    @classmethod
    def from_env(cls) -> "AgentConfig":
        active = get_active_ai_config()
        timeout_s = max(1.0, float(os.environ.get("AGENT_TIMEOUT_SECONDS", DEFAULT_TIMEOUT_SECONDS)))
        http_timeout_s = max(
            1.0,
            float(os.environ.get("AGENT_HTTP_TIMEOUT_SECONDS", timeout_s)),
        )
        return cls(
            provider=active.provider,
            ollama_base_url=active.base_url.rstrip("/"),
            model_name=active.model_name,
            api_key=active.api_key,
            max_tool_calls=max(1, int(os.environ.get("AGENT_MAX_TOOL_CALLS", DEFAULT_MAX_TOOL_CALLS))),
            timeout_seconds=timeout_s,
            http_timeout_seconds=http_timeout_s,
            keep_alive=os.environ.get("OLLAMA_KEEP_ALIVE", DEFAULT_KEEP_ALIVE),
            num_ctx=max(1024, int(os.environ.get("OLLAMA_NUM_CTX", DEFAULT_NUM_CTX))),
            num_predict=max(64, int(os.environ.get("OLLAMA_NUM_PREDICT", DEFAULT_NUM_PREDICT))),
            disable_ollama=os.environ.get("AGENT_DISABLE_OLLAMA", "0").lower() in ("1", "true", "yes"),
        )


def _preview_result(result: dict[str, Any], max_len: int = 240) -> str:
    if "error" in result:
        return f"error: {result['error']}"
    tool = result.get("tool")
    if tool == "lookup_ip_reputation":
        rep = result.get("reputation", {})
        text = (
            f"ip={result.get('ip')} verdict={rep.get('verdict')} "
            f"score={rep.get('risk_score')} seen={result.get('seen_in_events')}"
        )
    elif tool == "search_logs":
        text = f"matched={result.get('count')} events={result.get('evidence_ids', [])[:5]}"
    elif tool == "lookup_process_tree":
        text = f"host={result.get('host')} entries={result.get('count')} events={result.get('evidence_ids', [])[:5]}"
    elif tool == "search_past_cases":
        text = f"past_cases={result.get('count')}"
    else:
        text = json.dumps(result, ensure_ascii=False)
    return text if len(text) <= max_len else text[:max_len] + "..."


def _compact_tool_result_for_llm(result: dict[str, Any]) -> str:
    """Keep tool output compact so local 4B model on CPU evaluates fast."""
    tool = result.get("tool")
    if tool == "search_logs":
        compact_events = []
        for ev in (result.get("events") or [])[:5]:
            raw = str(ev.get("raw_log", ""))
            if len(raw) > 220:
                raw = raw[:220] + "..."
            compact_events.append(
                {
                    "id": ev.get("event_db_id"),
                    "ts": ev.get("timestamp"),
                    "type": ev.get("event_type"),
                    "win_id": ev.get("win_event_id"),
                    "host": ev.get("host"),
                    "user": ev.get("username"),
                    "ip": ev.get("src_ip"),
                    "sev": ev.get("severity"),
                    "raw": raw,
                }
            )
        return json.dumps(
            {"tool": tool, "count": result.get("count", 0), "events": compact_events},
            ensure_ascii=False,
        )
    if tool == "lookup_ip_reputation":
        rep = result.get("reputation", {})
        return json.dumps(
            {
                "tool": tool,
                "ip": result.get("ip"),
                "verdict": rep.get("verdict"),
                "score": rep.get("risk_score"),
                "category": rep.get("category"),
                "seen": result.get("seen_in_events"),
                "evidence_ids": (result.get("evidence_ids") or [])[:5],
            },
            ensure_ascii=False,
        )
    if tool == "lookup_process_tree":
        compact_chain = [
            {
                "id": e.get("event_db_id"),
                "ts": e.get("timestamp"),
                "type": e.get("event_type"),
                "user": e.get("username"),
                "actor": e.get("actor"),
                "group": e.get("group_name"),
                "detail": str(e.get("command_or_detail", ""))[:200],
            }
            for e in (result.get("timeline") or [])[:5]
        ]
        return json.dumps(
            {"tool": tool, "host": result.get("host"), "count": result.get("count", 0), "timeline": compact_chain},
            ensure_ascii=False,
        )
    if tool == "search_past_cases":
        return json.dumps(
            {
                "tool": tool,
                "count": result.get("count", 0),
                "cases": [
                    {"case_id": c.get("case_id"), "rule_id": c.get("rule_id"), "status": c.get("status"), "verdict": c.get("verdict")}
                    for c in (result.get("cases") or [])[:3]
                ],
            },
            ensure_ascii=False,
        )
    return json.dumps(result, ensure_ascii=False)


def _tool_dedupe_key(tool_name: str, arguments: dict[str, Any]) -> tuple[str, str]:
    """Identify semantically identical calls so fallback doesn't repeat them."""
    if tool_name == "lookup_ip_reputation":
        return (tool_name, str(arguments.get("ip", "")).strip())
    if tool_name == "search_past_cases":
        return (tool_name, f"{arguments.get('host', '')}|{arguments.get('rule_id', '')}|{arguments.get('username', '')}")
    if tool_name == "lookup_process_tree":
        return (tool_name, f"{arguments.get('host', '')}|{arguments.get('username', '')}")
    if tool_name == "search_logs" and arguments.get("event_ids"):
        ids = sorted(str(x) for x in arguments["event_ids"])
        return (tool_name, f"ids:{','.join(ids)}")
    return (tool_name, json.dumps(arguments, sort_keys=True, default=str))


def _parse_tool_arguments(raw_args: Any) -> dict[str, Any]:
    if isinstance(raw_args, dict):
        return raw_args
    if isinstance(raw_args, str):
        try:
            parsed = json.loads(raw_args)
            return parsed if isinstance(parsed, dict) else {}
        except json.JSONDecodeError:
            return {}
    return {}


def call_openai_compat_chat(
    messages: list[dict[str, Any]],
    config: AgentConfig,
    include_tools: bool,
    timeout: float,
) -> dict[str, Any]:
    """Call OpenRouter or NVIDIA NIM OpenAI-compatible /chat/completions endpoint."""
    if not config.api_key:
        raise ValueError(f"Missing API key for provider '{config.provider}'.")

    url = f"{config.ollama_base_url}/chat/completions"
    payload: dict[str, Any] = {
        "model": config.model_name,
        "messages": messages,
        "temperature": 0.1,
        "max_tokens": config.num_predict,
    }
    if include_tools:
        payload["tools"] = TOOL_SCHEMAS
        payload["tool_choice"] = "auto"

    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {config.api_key}",
    }
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = json.loads(resp.read().decode("utf-8"))

    choices = raw.get("choices") or []
    if not choices or not isinstance(choices[0], dict):
        raise ValueError(f"Invalid response payload from {config.provider} (missing choices).")
    msg = choices[0].get("message") or {}
    return {"message": msg}


def call_ollama_chat(
    messages: list[dict[str, Any]],
    config: AgentConfig,
    include_tools: bool,
    timeout: float,
) -> dict[str, Any]:
    """Call active provider chat endpoint (local Ollama default, or OpenRouter / NVIDIA NIM)."""
    if config.provider in ("openrouter", "nvidia_nim"):
        return call_openai_compat_chat(messages=messages, config=config, include_tools=include_tools, timeout=timeout)

    url = f"{config.ollama_base_url}/api/chat"
    payload: dict[str, Any] = {
        "model": config.model_name,
        "messages": messages,
        "stream": False,
        "think": False,
        "keep_alive": config.keep_alive,
        "options": {
            "temperature": 0.1,
            "num_ctx": config.num_ctx,
            "num_predict": config.num_predict,
        },
    }
    if include_tools:
        payload["tools"] = TOOL_SCHEMAS

    def _post(body: dict[str, Any]) -> dict[str, Any]:
        req = urllib.request.Request(
            url,
            data=json.dumps(body).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    try:
        return _post(payload)
    except urllib.error.HTTPError as exc:
        # Older Ollama versions may reject the optional "think" field
        if exc.code == 400 and "think" in payload:
            fallback_payload = {k: v for k, v in payload.items() if k != "think"}
            return _post(fallback_payload)
        raise


def _load_alert(alert_id: int, db_path: Path | None = None) -> dict[str, Any]:
    with db_session(db_path) as conn:
        row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
    if row is None:
        raise ValueError(f"Alert #{alert_id} not found.")
    alert = dict(row)
    alert["event_ids"] = json.loads(alert["event_ids_json"])
    return alert


def ensure_case_for_alert(
    alert: dict[str, Any],
    summary: str,
    db_path: Path | None = None,
) -> int:
    """Create a case row for the alert if one does not already exist (idempotent)."""
    now = utc_now()
    with db_session(db_path) as conn:
        existing = conn.execute(
            "SELECT id FROM cases WHERE alert_id = ? ORDER BY id ASC LIMIT 1",
            (int(alert["id"]),),
        ).fetchone()
        if existing is not None:
            conn.execute(
                "UPDATE cases SET updated_at = ? WHERE id = ?",
                (now, int(existing["id"])),
            )
            return int(existing["id"])

        title = f"[{alert['severity'].upper()}] {alert['rule_title']} ({alert.get('host') or 'unknown'})"
        cursor = conn.execute(
            """
            INSERT INTO cases (
                alert_id, title, status, verdict, close_reason,
                analyst_notes, created_at, updated_at
            ) VALUES (?, ?, 'open', NULL, NULL, ?, ?, ?)
            """,
            (
                int(alert["id"]),
                title,
                f"Auto-created by Day 2 triage run. Summary: {summary[:400]}",
                now,
                now,
            ),
        )
        return int(cursor.lastrowid)


def _record_agent_run(
    alert_id: int,
    model_name: str,
    status: str,
    tool_trace: list[dict[str, Any]],
    evidence_ids: list[int],
    summary: str,
    duration_ms: int,
    db_path: Path | None = None,
) -> int:
    with db_session(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO agent_runs (
                alert_id, model_name, status, tool_calls_json,
                evidence_ids_json, summary, duration_ms, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                int(alert_id),
                model_name,
                status,
                json.dumps(tool_trace),
                json.dumps(sorted(set(int(eid) for eid in evidence_ids))),
                summary,
                int(duration_ms),
                utc_now(),
            ),
        )
        return int(cursor.lastrowid)


def _run_tool_and_trace(
    tool_name: str,
    arguments: dict[str, Any],
    step: int,
    source: str,
    evidence_set: set[int],
    tool_trace: list[dict[str, Any]],
    db_path: Path | None = None,
) -> dict[str, Any]:
    t0 = time.monotonic()
    result = execute_tool(tool_name, arguments, db_path=db_path)
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    ev_ids = [int(eid) for eid in result.get("evidence_ids", [])]
    evidence_set.update(ev_ids)

    count = result.get("count")
    if count is None:
        count = result.get("seen_in_events", 0)

    tool_trace.append(
        {
            "step": step,
            "source": source,
            "tool": tool_name,
            "arguments": arguments,
            "result_count": int(count),
            "evidence_ids": ev_ids,
            "duration_ms": elapsed_ms,
            "error": result.get("error"),
            "skipped": False,
            "result_preview": _preview_result(result),
        }
    )
    return result


def _run_deterministic_fallback(
    alert: dict[str, Any],
    config: AgentConfig,
    tool_trace: list[dict[str, Any]],
    evidence_set: set[int],
    reason: str,
    db_path: Path | None = None,
) -> str:
    """Run deterministic read-only checks when Ollama fails, times out, or is disabled."""
    executed_items = [item for item in tool_trace if not item.get("skipped")]
    executed_count = len(executed_items)
    already_run_keys = {
        _tool_dedupe_key(str(item.get("tool", "")), item.get("arguments") or {})
        for item in executed_items
    }
    already_run_tools = {str(item.get("tool", "")) for item in executed_items}

    planned_calls: list[tuple[str, dict[str, Any]]] = []
    if alert.get("src_ip"):
        planned_calls.append(("lookup_ip_reputation", {"ip": alert["src_ip"]}))
    if alert.get("event_ids"):
        planned_calls.append(("search_logs", {"event_ids": list(alert["event_ids"])[:15], "limit": 15}))
    else:
        planned_calls.append(
            (
                "search_logs",
                {
                    "host": alert.get("host"),
                    "username": alert.get("username"),
                    "src_ip": alert.get("src_ip"),
                    "limit": 10,
                },
            )
        )
    if alert.get("host"):
        planned_calls.append(
            (
                "lookup_process_tree",
                {
                    "host": alert["host"],
                    "username": alert.get("username"),
                    "limit": 10,
                },
            )
        )
    planned_calls.append(
        (
            "search_past_cases",
            {
                "rule_id": alert.get("rule_id"),
                "host": alert.get("host"),
                "limit": 5,
            },
        )
    )

    ip_note = ""
    proc_note = ""
    case_note = ""
    log_note = ""

    for tool_name, args in planned_calls:
        key = _tool_dedupe_key(tool_name, args)
        # Skip duplicate checks already executed successfully during the Ollama phase
        if key in already_run_keys or (
            tool_name == "search_past_cases" and "search_past_cases" in already_run_tools
        ) or (
            tool_name == "lookup_process_tree" and "lookup_process_tree" in already_run_tools
        ):
            continue

        if executed_count >= config.max_tool_calls:
            tool_trace.append(
                {
                    "step": len(tool_trace) + 1,
                    "source": "fallback",
                    "tool": tool_name,
                    "arguments": args,
                    "result_count": 0,
                    "evidence_ids": [],
                    "duration_ms": 0,
                    "error": None,
                    "skipped": True,
                    "reason": "tool_call_limit_reached",
                    "result_preview": "skipped due to max_tool_calls limit",
                }
            )
            continue

        result = _run_tool_and_trace(
            tool_name=tool_name,
            arguments=args,
            step=len(tool_trace) + 1,
            source="fallback",
            evidence_set=evidence_set,
            tool_trace=tool_trace,
            db_path=db_path,
        )
        executed_count += 1
        already_run_keys.add(key)
        already_run_tools.add(tool_name)

        if tool_name == "lookup_ip_reputation" and "reputation" in result:
            rep = result["reputation"]
            ip_note = (
                f"IP {result['ip']} reputation={rep.get('verdict')} "
                f"(score={rep.get('risk_score')}, seen_events={result.get('seen_in_events')})."
            )
        elif tool_name == "search_logs":
            log_note = f"Log search returned {result.get('count', 0)} related events."
        elif tool_name == "lookup_process_tree":
            proc_note = f"Process tree returned {result.get('count', 0)} entries on {alert.get('host')}."
        elif tool_name == "search_past_cases":
            case_note = f"Past-case search found {result.get('count', 0)} matching case(s)."

    ev_sorted = sorted(evidence_set)
    parts = [
        f"[Fallback triage: {reason}]",
        f"Alert #{alert['id']} ({alert['rule_id']}, {alert['severity']}): {alert['summary']}",
        log_note,
        ip_note,
        proc_note,
        case_note,
        f"Linked evidence event IDs ({len(ev_sorted)}): {ev_sorted[:15]}{'...' if len(ev_sorted) > 15 else ''}.",
        "Recommended next check: human analyst should review the linked raw logs and confirm activity authorization.",
    ]
    return " ".join(p for p in parts if p)


def _is_timeout_error(exc: Exception) -> bool:
    if isinstance(exc, TimeoutError):
        return True
    if isinstance(exc, urllib.error.URLError) and isinstance(exc.reason, TimeoutError):
        return True
    return "timed out" in str(exc).lower()


def investigate_alert(
    alert_id: int,
    config: AgentConfig | None = None,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Investigate a single alert using local Qwen + read-only tools, with fallback."""
    init_db(db_path)
    cfg = config or AgentConfig.from_env()
    alert = _load_alert(alert_id, db_path=db_path)

    started = time.monotonic()
    deadline = started + cfg.timeout_seconds
    tool_trace: list[dict[str, Any]] = []
    evidence_set: set[int] = {int(eid) for eid in alert.get("event_ids", [])}

    status = "fallback"
    summary = ""

    if cfg.disable_ollama:
        summary = _run_deterministic_fallback(
            alert=alert,
            config=cfg,
            tool_trace=tool_trace,
            evidence_set=evidence_set,
            reason="ollama_disabled",
            db_path=db_path,
        )
    else:
        user_prompt = (
            f"Alert #{alert['id']} | {alert['rule_id']} ({alert['rule_title']}) | severity={alert['severity']}\n"
            f"Host={alert.get('host')} User={alert.get('username')} SrcIP={alert.get('src_ip')}\n"
            f"Window={alert['first_seen']} to {alert['last_seen']}\n"
            f"Alert event_ids={alert['event_ids'][:15]}\n"
            f"Summary: {alert['summary']}\n"
            f"Budget: max {cfg.max_tool_calls} tool calls. Batch your calls first, then summarize."
        )
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_prompt},
        ]

        tool_calls_used = 0
        executed_tool_names: set[str] = set()
        max_rounds = cfg.max_tool_calls + 2

        try:
            for _ in range(max_rounds):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("Agent investigation exceeded overall timeout.")

                # Once the agent has gathered logs + process/past-case context (or hit limit),
                # switch to summary mode without tool schemas to save CPU prompt-eval time.
                core_gathered = (
                    {"search_logs", "lookup_process_tree", "search_past_cases"}.issubset(executed_tool_names)
                    and (not alert.get("src_ip") or "lookup_ip_reputation" in executed_tool_names)
                )
                allow_tools = (tool_calls_used < cfg.max_tool_calls) and (not core_gathered)
                req_timeout = max(0.5, min(cfg.http_timeout_seconds, remaining))
                response = call_ollama_chat(
                    messages=messages,
                    config=cfg,
                    include_tools=allow_tools,
                    timeout=req_timeout,
                )

                message = response.get("message")
                if not isinstance(message, dict):
                    raise ValueError("Invalid response payload from Ollama (missing message object).")

                requested_calls = message.get("tool_calls") or []
                content = (message.get("content") or "").strip()

                if requested_calls:
                    messages.append(message)
                    for tc in requested_calls:
                        fn_info = tc.get("function") or {}
                        tool_name = str(fn_info.get("name", ""))
                        arguments = _parse_tool_arguments(fn_info.get("arguments"))

                        if tool_calls_used >= cfg.max_tool_calls:
                            tool_trace.append(
                                {
                                    "step": len(tool_trace) + 1,
                                    "source": "ollama",
                                    "tool": tool_name,
                                    "arguments": arguments,
                                    "result_count": 0,
                                    "evidence_ids": [],
                                    "duration_ms": 0,
                                    "error": None,
                                    "skipped": True,
                                    "reason": "tool_call_limit_reached",
                                    "result_preview": "skipped due to max_tool_calls limit",
                                }
                            )
                            continue

                        result = _run_tool_and_trace(
                            tool_name=tool_name,
                            arguments=arguments,
                            step=len(tool_trace) + 1,
                            source="ollama",
                            evidence_set=evidence_set,
                            tool_trace=tool_trace,
                            db_path=db_path,
                        )
                        tool_calls_used += 1
                        if not result.get("error"):
                            executed_tool_names.add(tool_name)
                        tool_msg: dict[str, Any] = {
                            "role": "tool",
                            "content": _compact_tool_result_for_llm(result),
                        }
                        if tc.get("id"):
                            tool_msg["tool_call_id"] = tc["id"]
                        messages.append(tool_msg)

                    if tool_calls_used >= cfg.max_tool_calls or (
                        {"search_logs", "lookup_process_tree", "search_past_cases"}.issubset(executed_tool_names)
                        and (not alert.get("src_ip") or "lookup_ip_reputation" in executed_tool_names)
                    ):
                        messages.append(
                            {
                                "role": "user",
                                "content": (
                                    "Evidence gathering complete. Do not call more tools. "
                                    "Write a concise 3-4 sentence triage summary now."
                                ),
                            }
                        )
                    continue

                if content:
                    status = "completed"
                    summary = content
                    break

                raise ValueError("Ollama returned neither tool calls nor a summary.")

            if not summary:
                # Reached loop limit without a final text summary
                ev_sorted = sorted(evidence_set)
                status = "completed" if tool_calls_used > 0 else "fallback"
                summary = (
                    f"Investigation reached tool/loop limit after {tool_calls_used} tool call(s) "
                    f"for alert #{alert['id']} ({alert['rule_id']}). "
                    f"Linked evidence event IDs ({len(ev_sorted)}): {ev_sorted[:15]}."
                )

        except Exception as exc:
            if _is_timeout_error(exc):
                status = "timeout"
                reason = f"timeout: {exc}"
            else:
                status = "fallback"
                reason = f"ollama_error: {type(exc).__name__}: {exc}"
            summary = _run_deterministic_fallback(
                alert=alert,
                config=cfg,
                tool_trace=tool_trace,
                evidence_set=evidence_set,
                reason=reason,
                db_path=db_path,
            )

    duration_ms = int((time.monotonic() - started) * 1000)
    evidence_sorted = sorted(evidence_set)

    agent_run_id = _record_agent_run(
        alert_id=alert_id,
        model_name=cfg.model_name,
        status=status,
        tool_trace=tool_trace,
        evidence_ids=evidence_sorted,
        summary=summary,
        duration_ms=duration_ms,
        db_path=db_path,
    )
    case_id = ensure_case_for_alert(alert=alert, summary=summary, db_path=db_path)

    return {
        "agent_run_id": agent_run_id,
        "case_id": case_id,
        "alert_id": alert_id,
        "rule_id": alert["rule_id"],
        "model_name": cfg.model_name,
        "status": status,
        "tool_calls_count": len([t for t in tool_trace if not t.get("skipped")]),
        "tool_calls_skipped": len([t for t in tool_trace if t.get("skipped")]),
        "evidence_ids_count": len(evidence_sorted),
        "evidence_ids": evidence_sorted,
        "duration_ms": duration_ms,
        "summary": summary,
    }


def investigate_all_alerts(
    config: AgentConfig | None = None,
    db_path: Path | None = None,
    skip_existing: bool = True,
) -> list[dict[str, Any]]:
    """Investigate all alerts in SQLite (skipping those that already have an agent run by default)."""
    init_db(db_path)
    with db_session(db_path) as conn:
        if skip_existing:
            rows = conn.execute(
                """
                SELECT a.id
                FROM alerts a
                WHERE NOT EXISTS (
                    SELECT 1 FROM agent_runs r WHERE r.alert_id = a.id
                )
                ORDER BY a.id ASC
                """
            ).fetchall()
        else:
            rows = conn.execute("SELECT id FROM alerts ORDER BY id ASC").fetchall()

    results: list[dict[str, Any]] = []
    for row in rows:
        results.append(investigate_alert(int(row["id"]), config=config, db_path=db_path))
    return results
