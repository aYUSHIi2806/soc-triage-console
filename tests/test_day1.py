"""Automated verification tests for Day 1 deliverables."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from fastapi.testclient import TestClient

from app.main import app
from app.detector import run_detection
from app.ingest import ingest_logs

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def test_raw_logs_exact_counts_and_ground_truth() -> None:
    linux_lines = (PROJECT_ROOT / "data" / "raw" / "linux_auth.log").read_text(encoding="utf-8").splitlines()
    win_lines = (PROJECT_ROOT / "data" / "raw" / "windows_events.jsonl").read_text(encoding="utf-8").splitlines()

    assert len(linux_lines) == 10_000
    assert len(win_lines) == 10_000

    gt = json.loads((PROJECT_ROOT / "data" / "ground_truth" / "incidents.json").read_text(encoding="utf-8"))
    assert gt["counts"]["total_events"] == 20_000
    assert len(gt["incidents"]) == 4

    for inc in gt["incidents"]:
        lines = linux_lines if inc["source_type"] == "linux" else win_lines
        assert len(inc["raw_line_numbers"]) >= 2
        for line_no in inc["raw_line_numbers"]:
            raw_line = lines[line_no - 1]
            if inc["source_type"] == "windows":
                obj = json.loads(raw_line)
                assert obj["host"] == inc["host"]
                assert inc["username"] in (obj.get("username"), obj.get("target_user"))
            else:
                assert inc["host"] in raw_line
                assert inc["username"] in raw_line


def test_sqlite_schema_and_raw_log_preservation() -> None:
    db_path = PROJECT_ROOT / "data" / "soc.db"
    assert db_path.exists()

    linux_lines = (PROJECT_ROOT / "data" / "raw" / "linux_auth.log").read_text(encoding="utf-8").splitlines()
    win_lines = (PROJECT_ROOT / "data" / "raw" / "windows_events.jsonl").read_text(encoding="utf-8").splitlines()

    conn = sqlite3.connect(str(db_path))
    try:
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        assert {"sources", "events", "alerts", "cases", "agent_runs"}.issubset(tables)
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []

        assert conn.execute("SELECT COUNT(*) FROM sources").fetchone()[0] == 2
        assert conn.execute("SELECT COUNT(*) FROM events WHERE source_type='linux'").fetchone()[0] == 10_000
        assert conn.execute("SELECT COUNT(*) FROM events WHERE source_type='windows'").fetchone()[0] == 10_000
        assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 20_000

        for source_type, raw_log, parsed_json in conn.execute(
            "SELECT source_type, raw_log, parsed_json FROM events"
        ):
            line_no = json.loads(parsed_json)["raw_line_no"]
            expected = linux_lines[line_no - 1] if source_type == "linux" else win_lines[line_no - 1]
            assert raw_log == expected
    finally:
        conn.close()


def test_rules_match_ground_truth_and_evidence_ids() -> None:
    gt = json.loads((PROJECT_ROOT / "data" / "ground_truth" / "incidents.json").read_text(encoding="utf-8"))
    conn = sqlite3.connect(str(PROJECT_ROOT / "data" / "soc.db"))
    conn.row_factory = sqlite3.Row
    try:
        alerts = [dict(r) for r in conn.execute("SELECT * FROM alerts ORDER BY id")]
        matched_alert_ids: set[int] = set()

        for inc in gt["incidents"]:
            matched = [
                a
                for a in alerts
                if a["rule_id"] == inc["expected_rule_id"]
                and a["host"] == inc["host"]
                and a["username"] == inc["username"]
            ]
            assert len(matched) == 1, f"Expected 1 alert for {inc['incident_id']}, got {len(matched)}"
            alert = matched[0]
            matched_alert_ids.add(alert["id"])

            event_ids = json.loads(alert["event_ids_json"])
            assert len(event_ids) == alert["event_count"]
            placeholders = ",".join("?" for _ in event_ids)
            ev_rows = conn.execute(
                f"SELECT id, parsed_json FROM events WHERE id IN ({placeholders})",
                event_ids,
            ).fetchall()
            assert len(ev_rows) == len(event_ids)
            alert_lines = sorted(json.loads(r["parsed_json"])["raw_line_no"] for r in ev_rows)
            assert alert_lines == sorted(inc["raw_line_numbers"])

        # Zero false positives and zero missed incidents
        assert len(matched_alert_ids) == len(gt["incidents"])
        assert len(alerts) == len(matched_alert_ids)
    finally:
        conn.close()


def test_idempotent_ingest_and_detection() -> None:
    ingest_stats = ingest_logs()
    assert ingest_stats["newly_inserted"] == 0
    assert ingest_stats["db_total_events"] == 20_000

    detect_stats = run_detection()
    assert detect_stats["rules_loaded"] == 3
    assert detect_stats["alerts_matched"] == 4
    assert detect_stats["newly_inserted"] == 0
    assert detect_stats["total_alerts"] == 4


def test_fastapi_endpoints_and_html_list() -> None:
    client = TestClient(app)

    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    stats = client.get("/api/stats")
    assert stats.status_code == 200
    assert stats.json() == {
        "sources": 2,
        "total_events": 20_000,
        "linux_events": 10_000,
        "windows_events": 10_000,
        "total_alerts": 4,
        "high_alerts": 4,
        "critical_alerts": 0,
    }

    alerts = client.get("/api/alerts")
    assert alerts.status_code == 200
    data = alerts.json()
    assert len(data) == 4
    rule_ids = {a["rule_id"] for a in data}
    assert rule_ids == {"soc-rule-001", "soc-rule-002", "soc-rule-003"}

    assert len(client.get("/api/alerts?severity=high").json()) == 4
    assert len(client.get("/api/alerts?severity=low").json()) == 0

    page = client.get("/")
    assert page.status_code == 200
    assert "Small Office SOC Triage Console" in page.text
    assert "20,000" in page.text
    assert "Linux SSH Brute Force Followed by Successful Login" in page.text
    assert "New Admin or Privileged User Created" in page.text
    assert "Suspicious PowerShell Execution" in page.text
