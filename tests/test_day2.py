"""Automated verification tests for Day 2 deliverables.

Uses isolated temporary copies of data/soc.db for write tests so the live
database is never polluted by mocked unit tests.
"""

from __future__ import annotations

import json
import shutil
import sqlite3
import urllib.error
from pathlib import Path
from typing import Any
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.agent import AgentConfig, investigate_alert, investigate_all_alerts
from app.main import app
from app.tools import (
    execute_tool,
    lookup_ip_reputation,
    lookup_process_tree,
    search_logs,
    search_past_cases,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
LIVE_DB = PROJECT_ROOT / "data" / "soc.db"


def _copy_db(tmp_path: Path) -> Path:
    dest = tmp_path / "soc_copy.db"
    shutil.copy2(LIVE_DB, dest)
    # Reset Day 2 output tables in the temp copy so tests do not depend on live run history
    conn = sqlite3.connect(str(dest))
    try:
        conn.execute("DELETE FROM cases")
        conn.execute("DELETE FROM agent_runs")
        conn.commit()
    finally:
        conn.close()
    return dest


def test_read_only_tools_basic_and_safety(tmp_path: Path) -> None:
    db = _copy_db(tmp_path)

    # 1. Log search
    logs = search_logs(host="web-srv-01", src_ip="185.220.101.45", limit=20, db_path=db)
    assert logs["count"] == 13
    assert len(logs["evidence_ids"]) == 13

    # 2. Local IP reputation lookup
    bad_ip = lookup_ip_reputation("185.220.101.45", db_path=db)
    assert bad_ip["reputation"]["verdict"] == "malicious"
    assert bad_ip["seen_in_events"] == 13
    assert len(bad_ip["evidence_ids"]) == 10

    lan_ip = lookup_ip_reputation("10.10.2.15", db_path=db)
    assert lan_ip["reputation"]["verdict"] == "internal_benign"

    subnet_ip = lookup_ip_reputation("10.10.55.99", db_path=db)
    assert subnet_ip["reputation"]["verdict"] == "internal_trusted"

    invalid_ip = lookup_ip_reputation("not-an-ip", db_path=db)
    assert "error" in invalid_ip

    # 3. Process-tree lookup (must surface INC-004 suspicious PowerShell on HR-WS-02)
    ps_tree = lookup_process_tree(host="HR-WS-02", username="corp\\a.verma", limit=10, db_path=db)
    assert ps_tree["count"] >= 2
    details = " ".join(e["command_or_detail"].lower() for e in ps_tree["timeline"])
    assert "windowstyle hidden" in details
    assert "downloadstring" in details

    # 4. Past-case search (empty before runs)
    empty_cases = search_past_cases(rule_id="soc-rule-001", db_path=db)
    assert empty_cases["count"] == 0

    # 5. Disallowed / unknown tool rejected cleanly
    bad_tool = execute_tool("block_ip", {"ip": "185.220.101.45"}, db_path=db)
    assert "error" in bad_tool
    assert bad_tool["evidence_ids"] == []


def test_agent_ollama_tool_loop_saves_trace_and_evidence(tmp_path: Path) -> None:
    db = _copy_db(tmp_path)
    cfg = AgentConfig(max_tool_calls=6, timeout_seconds=30.0)

    responses = [
        {
            "message": {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    {
                        "function": {
                            "name": "lookup_ip_reputation",
                            "arguments": {"ip": "185.220.101.45"},
                        }
                    },
                    {
                        "function": {
                            "name": "search_logs",
                            "arguments": {"host": "web-srv-01", "src_ip": "185.220.101.45", "limit": 15},
                        }
                    },
                ],
            }
        },
        {
            "message": {
                "role": "assistant",
                "content": "SSH brute force succeeded from malicious IP 185.220.101.45 targeting devops on web-srv-01.",
            }
        },
    ]

    with patch("app.agent.call_ollama_chat", side_effect=responses):
        res = investigate_alert(1, config=cfg, db_path=db)

    assert res["status"] == "completed"
    assert res["tool_calls_count"] == 2
    assert res["tool_calls_skipped"] == 0
    assert res["evidence_ids_count"] == 13
    assert res["case_id"] >= 1

    conn = sqlite3.connect(str(db))
    conn.row_factory = sqlite3.Row
    try:
        run_row = conn.execute("SELECT * FROM agent_runs WHERE id = ?", (res["agent_run_id"],)).fetchone()
        assert run_row["status"] == "completed"
        assert run_row["model_name"] == "qwen3.5:4b"
        trace = json.loads(run_row["tool_calls_json"])
        assert [t["tool"] for t in trace] == ["lookup_ip_reputation", "search_logs"]
        ev_ids = json.loads(run_row["evidence_ids_json"])
        assert len(ev_ids) == 13

        case_row = conn.execute("SELECT * FROM cases WHERE alert_id = 1").fetchone()
        assert case_row is not None
        assert case_row["status"] == "open"
        assert case_row["verdict"] is None
    finally:
        conn.close()


def test_agent_enforces_tool_call_limit(tmp_path: Path) -> None:
    db = _copy_db(tmp_path)
    cfg = AgentConfig(max_tool_calls=2, timeout_seconds=30.0)

    def fake_ollama(messages: list[dict[str, Any]], config: AgentConfig, include_tools: bool, timeout: float) -> dict[str, Any]:
        if include_tools:
            return {
                "message": {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [
                        {"function": {"name": "lookup_ip_reputation", "arguments": {"ip": "185.220.101.45"}}},
                        {"function": {"name": "search_logs", "arguments": {"host": "web-srv-01", "limit": 5}}},
                        {"function": {"name": "search_past_cases", "arguments": {"rule_id": "soc-rule-001"}}},
                    ],
                }
            }
        return {"message": {"role": "assistant", "content": "Summary after hitting tool limit."}}

    with patch("app.agent.call_ollama_chat", side_effect=fake_ollama):
        res = investigate_alert(1, config=cfg, db_path=db)

    assert res["status"] == "completed"
    assert res["tool_calls_count"] == 2
    assert res["tool_calls_skipped"] == 1


def test_agent_timeout_triggers_fallback_and_creates_case(tmp_path: Path) -> None:
    db = _copy_db(tmp_path)
    cfg = AgentConfig(max_tool_calls=4, timeout_seconds=2.0)

    with patch("app.agent.call_ollama_chat", side_effect=TimeoutError("Ollama timed out")):
        res = investigate_alert(4, config=cfg, db_path=db)

    assert res["status"] == "timeout"
    assert res["case_id"] >= 1
    assert res["tool_calls_count"] >= 3
    assert "Fallback triage" in res["summary"]


def test_agent_unreachable_fallback_and_idempotent_case(tmp_path: Path) -> None:
    db = _copy_db(tmp_path)
    cfg = AgentConfig(ollama_base_url="http://127.0.0.1:19999", max_tool_calls=4, timeout_seconds=5.0)

    with patch(
        "app.agent.call_ollama_chat",
        side_effect=urllib.error.URLError("Connection refused"),
    ):
        r1 = investigate_alert(1, config=cfg, db_path=db)
        r2 = investigate_alert(1, config=cfg, db_path=db)

    assert r1["status"] == "fallback"
    assert r2["status"] == "fallback"
    assert r1["case_id"] == r2["case_id"]

    # Confirm past-case search finds the case on the second run
    conn = sqlite3.connect(str(db))
    try:
        case_count = conn.execute("SELECT COUNT(*) FROM cases WHERE alert_id = 1").fetchone()[0]
        run_count = conn.execute("SELECT COUNT(*) FROM agent_runs WHERE alert_id = 1").fetchone()[0]
        assert case_count == 1
        assert run_count == 2
    finally:
        conn.close()


def test_investigate_all_alerts_skips_existing(tmp_path: Path) -> None:
    db = _copy_db(tmp_path)
    cfg = AgentConfig(disable_ollama=True, max_tool_calls=4)

    first = investigate_all_alerts(config=cfg, db_path=db, skip_existing=True)
    assert len(first) == 4
    second = investigate_all_alerts(config=cfg, db_path=db, skip_existing=True)
    assert len(second) == 0


def test_day2_fastapi_read_only_endpoints() -> None:
    client = TestClient(app)
    assert client.get("/health").json()["stage"] == "day2"
    assert client.get("/api/agent-runs").status_code == 200
    assert client.get("/api/alerts/1/agent-runs").status_code == 200
    assert client.get("/api/cases").status_code == 200


def test_powershell_evidence_retrieval_and_multi_token_search(tmp_path: Path) -> None:
    db = _copy_db(tmp_path)

    # Direct event_ids lookup retrieves both 4104 and 4688 intact
    direct = search_logs(event_ids=[16512, 16515], limit=10, db_path=db)
    assert direct["count"] == 2
    assert direct["evidence_ids"] == [16512, 16515]
    combined = " ".join(ev["raw_log"].lower() for ev in direct["events"])
    assert "encodedcommand" in combined
    assert "downloadstring" in combined

    # Multi-token query + comma-separated event_type ranks both suspicious events first
    multi = search_logs(
        host="HR-WS-02",
        username="corp\\a.verma",
        event_type="powershell_exec,process_create",
        query="encodedcommand downloadstring iex net.webclient",
        limit=5,
        db_path=db,
    )
    assert multi["count"] >= 2
    assert {16512, 16515}.issubset(set(multi["evidence_ids"][:2]))

    # Internal DHCP IP lookup should not flood evidence_ids with 10 benign morning events
    dhcp = lookup_ip_reputation("10.10.10.41", db_path=db)
    assert dhcp["reputation"]["verdict"] == "internal_trusted"
    assert dhcp["seen_in_events"] == 54
    assert len(dhcp["evidence_ids"]) <= 5


def test_fallback_skips_duplicate_tool_calls_after_timeout(tmp_path: Path) -> None:
    db = _copy_db(tmp_path)
    cfg = AgentConfig(max_tool_calls=2, timeout_seconds=10.0)

    responses = [
        {
            "message": {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    {
                        "function": {
                            "name": "lookup_ip_reputation",
                            "arguments": {"ip": "10.10.10.41"},
                        }
                    }
                ],
            }
        },
        TimeoutError("simulated timeout on second call"),
    ]

    with patch("app.agent.call_ollama_chat", side_effect=responses):
        res = investigate_alert(4, config=cfg, db_path=db)

    assert res["status"] == "timeout"
    assert res["tool_calls_count"] == 2
    assert {16512, 16515}.issubset(set(res["evidence_ids"]))

    conn = sqlite3.connect(str(db))
    conn.row_factory = sqlite3.Row
    try:
        row = conn.execute("SELECT tool_calls_json FROM agent_runs WHERE id = ?", (res["agent_run_id"],)).fetchone()
        trace = json.loads(row["tool_calls_json"])
        executed_tools = [t["tool"] for t in trace if not t.get("skipped")]
        # Fallback must NOT repeat lookup_ip_reputation; it must use the remaining slot for search_logs
        assert executed_tools == ["lookup_ip_reputation", "search_logs"]
    finally:
        conn.close()
