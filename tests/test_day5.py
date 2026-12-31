"""Automated Day 5 tests: AI provider setup screen (Ollama/OpenRouter/NIM), BYOK safety, and release builder."""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import zipfile
from pathlib import Path
from typing import Any
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.agent import AgentConfig, investigate_alert
from app.ai_config import (
    clear_runtime_ai_config,
    get_active_ai_config,
    get_public_ai_status,
    set_runtime_ai_config,
)
from app.database import init_db
from app.main import app
from scripts.build_release import build_release_zip

PROJECT_ROOT = Path(__file__).resolve().parent.parent
LIVE_DB = PROJECT_ROOT / "data" / "soc.db"


def _copy_db(tmp_path: Path) -> Path:
    dest = tmp_path / "soc_day5.db"
    shutil.copy2(LIVE_DB, dest)
    init_db(dest)
    return dest


def test_ai_provider_setup_key_never_exposed_and_resets() -> None:
    clear_runtime_ai_config()
    try:
        # Default is local Ollama
        status = get_public_ai_status()
        assert status["provider"] == "ollama"
        assert status["api_key_configured"] is False

        # OpenRouter without API key must fail cleanly
        try:
            set_runtime_ai_config(provider="openrouter", api_key="")
            raise AssertionError("Expected ValueError without API key")
        except ValueError:
            pass

        # Valid BYOK key stays in memory and is NEVER echoed back
        fake_key = "sk-test-never-expose-987654321"
        client = TestClient(app)
        resp = client.post(
            "/ai-setup",
            data={"provider": "openrouter", "model_name": "qwen/qwen-2.5-7b-instruct", "api_key": fake_key},
            follow_redirects=True,
        )
        assert resp.status_code == 200
        assert fake_key not in resp.text
        assert "configured (in-memory only)" in resp.text

        api_status = client.get("/api/ai-status")
        assert api_status.status_code == 200
        assert fake_key not in api_status.text
        assert api_status.json()["provider"] == "openrouter"
        assert api_status.json()["api_key_configured"] is True

        # Clear key resets cleanly back to default Ollama
        cleared = client.post("/ai-setup/clear", follow_redirects=True)
        assert cleared.status_code == 200
        assert get_active_ai_config().provider == "ollama"
        assert get_active_ai_config().api_key == ""
    finally:
        clear_runtime_ai_config()


def test_nvidia_nim_openai_compat_tool_loop_with_tool_call_id(tmp_path: Path) -> None:
    db = _copy_db(tmp_path)
    cfg = AgentConfig(
        provider="nvidia_nim",
        ollama_base_url="https://integrate.api.nvidia.com/v1",
        model_name="meta/llama-3.1-8b-instruct",
        api_key="test-token-placeholder-123",
        max_tool_calls=4,
        timeout_seconds=10.0,
    )

    seen_payloads: list[dict[str, Any]] = []

    class _FakeResp:
        def __init__(self, body: dict[str, Any]) -> None:
            self._raw = json.dumps(body).encode("utf-8")

        def read(self) -> bytes:
            return self._raw

        def __enter__(self) -> "_FakeResp":
            return self

        def __exit__(self, *_args: object) -> bool:
            return False

    replies = [
        {
            "choices": [
                {
                    "message": {
                        "role": "assistant",
                        "content": "",
                        "tool_calls": [
                            {
                                "id": "call_ps_1",
                                "type": "function",
                                "function": {
                                    "name": "search_logs",
                                    "arguments": json.dumps({"event_ids": [16512, 16515]}),
                                },
                            }
                        ],
                    }
                }
            ]
        },
        {
            "choices": [
                {
                    "message": {
                        "role": "assistant",
                        "content": "Suspicious PowerShell confirmed on HR-WS-02 (events 16512, 16515). Recommend analyst review.",
                    }
                }
            ]
        },
    ]

    def _fake_urlopen(req: Any, timeout: float = 10.0) -> _FakeResp:
        payload = json.loads(req.data.decode("utf-8"))
        seen_payloads.append(payload)
        assert req.headers.get("Authorization") == "Bearer test-token-placeholder-123"
        return _FakeResp(replies[len(seen_payloads) - 1])

    with patch("urllib.request.urlopen", side_effect=_fake_urlopen):
        result = investigate_alert(4, config=cfg, db_path=db)

    assert result["status"] == "completed"
    assert result["evidence_ids"] == [16512, 16515]
    # Confirm OpenAI-compatible tool_call_id was echoed on the role=tool message
    second_messages = seen_payloads[1]["messages"]
    tool_msgs = [m for m in second_messages if m.get("role") == "tool"]
    assert len(tool_msgs) == 1
    assert tool_msgs[0]["tool_call_id"] == "call_ps_1"

    # Confirm API key was NEVER written into SQLite
    conn = sqlite3.connect(str(db))
    dump = conn.execute("SELECT summary, tool_calls_json FROM agent_runs WHERE id = ?", (result["agent_run_id"],)).fetchone()
    conn.close()
    assert "test-token-placeholder-123" not in dump[0]
    assert "test-token-placeholder-123" not in dump[1]


def test_case_investigate_route_uses_fallback_safely(tmp_path: Path) -> None:
    db = _copy_db(tmp_path)
    prev_db = os.environ.get("SOC_DB_PATH")
    prev_dis = os.environ.get("AGENT_DISABLE_OLLAMA")
    os.environ["SOC_DB_PATH"] = str(db)
    os.environ["AGENT_DISABLE_OLLAMA"] = "1"
    try:
        client = TestClient(app)
        resp = client.post("/cases/1/investigate", follow_redirects=False)
        assert resp.status_code == 303
        assert resp.headers["location"] == "/cases/1?saved=1"

        conn = sqlite3.connect(str(db))
        cnt = conn.execute("SELECT COUNT(*) FROM agent_runs WHERE alert_id = 1").fetchone()[0]
        conn.close()
        assert cnt >= 1
    finally:
        if prev_db is None:
            os.environ.pop("SOC_DB_PATH", None)
        else:
            os.environ["SOC_DB_PATH"] = prev_db
        if prev_dis is None:
            os.environ.pop("AGENT_DISABLE_OLLAMA", None)
        else:
            os.environ["AGENT_DISABLE_OLLAMA"] = prev_dis


def test_release_zip_excludes_secrets_and_caches(tmp_path: Path) -> None:
    out_zip = tmp_path / "test-release.zip"
    # docs/demo_script.md and docs/reviewer_summary.md exist for real builds
    stats = build_release_zip(output_path=out_zip)
    assert stats["secret_scan_hits"] == 0
    assert stats["file_count"] >= 25

    with zipfile.ZipFile(out_zip, "r") as zf:
        names = set(zf.namelist())
        assert "soc-triage-console/.env" not in names
        assert "soc-triage-console/.env.example" in names
        assert "soc-triage-console/data/soc.db" not in names
        assert "soc-triage-console/README.md" in names
        assert "soc-triage-console/CHANGELOG.md" in names
