"""Automated verification tests for Day 3 deliverables.

Uses isolated temporary copies of data/soc.db for mutation tests so the live
database is never modified during pytest runs.
"""

from __future__ import annotations

import io
import json
import os
import shutil
import sqlite3
from pathlib import Path

from fastapi.testclient import TestClient
from pypdf import PdfReader

from app.console import (
    add_case_comment,
    create_or_get_case_for_alert,
    get_case_detail,
    list_alert_queue,
    update_case_triage,
)
from app.database import init_db
from app.main import app
from app.reports import (
    build_daily_report_data,
    render_daily_report_html,
    render_daily_report_pdf,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
LIVE_DB = PROJECT_ROOT / "data" / "soc.db"


def _copy_db(tmp_path: Path) -> Path:
    dest = tmp_path / "soc_day3.db"
    shutil.copy2(LIVE_DB, dest)
    init_db(dest)
    return dest


def test_alert_queue_filters_and_enrichment(tmp_path: Path) -> None:
    db = _copy_db(tmp_path)

    all_rows = list_alert_queue(db_path=db)
    assert len(all_rows) == 4
    assert all(r["case_id"] is not None for r in all_rows)
    assert all(r["latest_run_id"] is not None for r in all_rows)

    high_open = list_alert_queue(severity="high", status="open", db_path=db)
    assert len(high_open) == 4

    ps_only = list_alert_queue(q="HR-WS-02", db_path=db)
    assert len(ps_only) == 1
    assert ps_only[0]["rule_id"] == "soc-rule-003"
    assert ps_only[0]["latest_run_status"] == "completed"

    assert list_alert_queue(severity="low", db_path=db) == []
    assert list_alert_queue(status="closed", db_path=db) == []


def test_case_detail_timeline_evidence_and_missing_evidence_detection(tmp_path: Path) -> None:
    db = _copy_db(tmp_path)

    detail = get_case_detail(4, db_path=db)
    assert detail is not None
    assert detail["alert"]["rule_id"] == "soc-rule-003"
    assert detail["latest_run"]["status"] == "completed"
    assert detail["missing_evidence_ids"] == []
    assert len(detail["evidence"]) >= 2

    # Chronological timeline order check
    timestamps = [e["timestamp"] for e in detail["timeline"]]
    assert timestamps == sorted(timestamps)

    # Confirm raw_log contains original PowerShell event details
    ps_raw = " ".join(e["raw_log"].lower() for e in detail["evidence"] if e["id"] in (16512, 16515))
    assert "encodedcommand" in ps_raw
    assert "downloadstring" in ps_raw

    # Simulate a missing referenced event ID and confirm UI/service surfaces it
    conn = sqlite3.connect(str(db))
    try:
        cur_ids = json.loads(conn.execute("SELECT event_ids_json FROM alerts WHERE id = 4").fetchone()[0])
        cur_ids.append(999999)
        conn.execute("UPDATE alerts SET event_ids_json = ? WHERE id = 4", (json.dumps(cur_ids),))
        conn.commit()
    finally:
        conn.close()

    detail_missing = get_case_detail(4, db_path=db)
    assert detail_missing is not None
    assert detail_missing["missing_evidence_ids"] == [999999]


def test_verdict_status_sync_close_validation_and_reopen(tmp_path: Path) -> None:
    db = _copy_db(tmp_path)

    # Closing without verdict or close_reason must fail cleanly
    for bad_verdict, bad_reason in ((None, "Some reason"), ("true_positive", None), ("true_positive", "   ")):
        try:
            update_case_triage(4, status="closed", verdict=bad_verdict, close_reason=bad_reason, db_path=db)
            raise AssertionError("Expected ValueError when closing without verdict and close_reason")
        except ValueError:
            pass

    # Move to investigating -> alert must sync to in_review
    updated = update_case_triage(4, status="investigating", verdict="true_positive", db_path=db)
    assert updated["status"] == "investigating"
    assert updated["alert_status"] == "in_review"

    conn = sqlite3.connect(str(db))
    try:
        assert conn.execute("SELECT status FROM alerts WHERE id = 4").fetchone()[0] == "in_review"
    finally:
        conn.close()

    # Close with both verdict and close_reason -> alert must sync to closed
    closed = update_case_triage(
        4,
        status="closed",
        verdict="true_positive",
        close_reason="Confirmed malicious — escalated for manual remediation",
        db_path=db,
    )
    assert closed["status"] == "closed"
    assert closed["alert_status"] == "closed"
    assert closed["close_reason"] == "Confirmed malicious — escalated for manual remediation"

    # Reopen -> stale close_reason must be cleared and alert synced back to open
    reopened = update_case_triage(4, status="open", verdict="true_positive", close_reason="stale", db_path=db)
    assert reopened["status"] == "open"
    assert reopened["alert_status"] == "open"
    assert reopened["close_reason"] is None


def test_comments_prevent_duplicates_and_blank_entries(tmp_path: Path) -> None:
    db = _copy_db(tmp_path)

    # Blank / whitespace rejected
    try:
        add_case_comment(4, body="   ", author="analyst", db_path=db)
        raise AssertionError("Expected ValueError for blank comment")
    except ValueError:
        pass

    first = add_case_comment(4, body="Verified PowerShell script block on HR-WS-02.", author="s.patel", db_path=db)
    assert first["created"] is True
    assert first["duplicate"] is False

    # Same comment (even with extra whitespace/case difference) is deduplicated
    dup = add_case_comment(4, body="  verified powershell   script block on hr-ws-02. ", author="S.Patel", db_path=db)
    assert dup["created"] is False
    assert dup["duplicate"] is True

    # Distinct comment is allowed
    second = add_case_comment(4, body="Escalated to IT owner for manual password check.", author="s.patel", db_path=db)
    assert second["created"] is True

    detail = get_case_detail(4, db_path=db)
    assert detail is not None
    assert len(detail["comments"]) == 2


def test_create_case_for_alert_idempotent(tmp_path: Path) -> None:
    db = _copy_db(tmp_path)
    c1 = create_or_get_case_for_alert(1, db_path=db)
    c2 = create_or_get_case_for_alert(1, db_path=db)
    assert c1 == c2


def test_daily_report_html_and_pdf_parseable_with_pypdf(tmp_path: Path) -> None:
    db = _copy_db(tmp_path)
    update_case_triage(
        4,
        status="closed",
        verdict="true_positive",
        close_reason="Confirmed malicious (PowerShell & stage.ps1)",
        db_path=db,
    )
    add_case_comment(4, body="Report check comment — verified corp\\a.verma.", author="analyst", db_path=db)

    data = build_daily_report_data(db_path=db)
    assert data["dataset"]["total_events"] == 20_000
    assert data["totals"]["alerts"] == 4
    assert data["verdict_counts"]["true_positive"] == 1
    assert data["case_status_counts"]["closed"] == 1
    assert data["totals"]["comments"] == 1

    html = render_daily_report_html(data)
    assert "Daily Security Report" in html
    assert "Confirmed malicious (PowerShell &amp; stage.ps1)" in html
    assert "soc-rule-003" in html

    pdf_bytes = render_daily_report_pdf(data)
    assert pdf_bytes.startswith(b"%PDF-1.4")

    reader = PdfReader(io.BytesIO(pdf_bytes))
    assert len(reader.pages) >= 1
    extracted = "\n".join(page.extract_text() or "" for page in reader.pages)
    assert "Daily Security Report" in extracted
    assert "soc-rule-001" in extracted
    assert "soc-rule-003" in extracted
    assert "Confirmed malicious (PowerShell & stage.ps1)" in extracted
    assert "corp\\a.verma" in extracted

    # Date filter with no matching alerts must still render valid HTML & PDF
    empty_data = build_daily_report_data(report_date="2025-01-01", db_path=db)
    assert empty_data["totals"]["alerts"] == 0
    empty_pdf = render_daily_report_pdf(empty_data)
    assert len(PdfReader(io.BytesIO(empty_pdf)).pages) == 1


def test_day3_fastapi_routes_end_to_end(tmp_path: Path) -> None:
    db = _copy_db(tmp_path)
    prev = os.environ.get("SOC_DB_PATH")
    os.environ["SOC_DB_PATH"] = str(db)
    try:
        client = TestClient(app)

        # Alert queue page with filters
        q_resp = client.get("/?severity=high&status=open&q=HR-WS-02")
        assert q_resp.status_code == 200
        assert "Open Case" in q_resp.text
        assert "soc-rule-003" in q_resp.text

        # Case detail page
        c_resp = client.get("/cases/4")
        assert c_resp.status_code == 200
        assert "AI Investigation Summary" in c_resp.text
        assert "Event Timeline" in c_resp.text
        assert "Evidence Viewer" in c_resp.text

        # Invalid close via HTML form shows inline error (400)
        bad_close = client.post(
            "/cases/4/triage",
            data={"status": "closed", "verdict": "", "close_reason": ""},
            follow_redirects=False,
        )
        assert bad_close.status_code == 400
        assert "verdict is required" in bad_close.text.lower()

        # Valid close via API PATCH syncs alert status
        ok_patch = client.patch(
            "/api/cases/4",
            json={
                "status": "closed",
                "verdict": "true_positive",
                "close_reason": "Verified malicious PowerShell execution",
            },
        )
        assert ok_patch.status_code == 200
        assert ok_patch.json()["alert_status"] == "closed"

        # Empty comment via HTML form shows friendly error (400), not 422
        empty_form = client.post("/cases/4/comments", data={"author": "analyst", "body": ""})
        assert empty_form.status_code == 400
        assert "cannot be empty" in empty_form.text.lower()

        # Comment via API creates then deduplicates
        c1 = client.post("/api/cases/4/comments", json={"author": "analyst", "body": "Checked logs."})
        assert c1.status_code == 201
        c2 = client.post("/api/cases/4/comments", json={"author": "analyst", "body": "Checked logs."})
        assert c2.status_code == 200
        assert c2.json()["duplicate"] is True

        # XSS payload escaped in HTML page
        client.post("/api/cases/4/comments", json={"author": "analyst", "body": "<script>alert(1)</script>"})
        xss_page = client.get("/cases/4")
        assert "<script>alert(1)</script>" not in xss_page.text
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in xss_page.text

        # Daily reports (HTML page, HTML download, PDF download, JSON API)
        assert client.get("/reports/daily").status_code == 200
        html_dl = client.get("/reports/daily.html")
        assert html_dl.status_code == 200
        assert "attachment" in html_dl.headers.get("content-disposition", "")

        pdf_dl = client.get("/reports/daily.pdf")
        assert pdf_dl.status_code == 200
        assert pdf_dl.headers["content-type"] == "application/pdf"
        assert pdf_dl.content.startswith(b"%PDF-1.4")

        rep_json = client.get("/api/reports/daily")
        assert rep_json.status_code == 200
        assert rep_json.json()["totals"]["alerts"] == 4
        assert rep_json.json()["case_status_counts"]["closed"] == 1

        # Missing case returns 404
        assert client.get("/cases/9999").status_code == 404
        assert client.get("/api/cases/9999").status_code == 404
    finally:
        if prev is None:
            os.environ.pop("SOC_DB_PATH", None)
        else:
            os.environ["SOC_DB_PATH"] = prev
