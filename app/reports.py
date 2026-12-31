"""Daily security report builder (HTML and pure-Python PDF 1.4, Day 3)."""

from __future__ import annotations

import textwrap
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from app.console import VERDICT_LABELS, _safe_json_list, list_alert_queue
from app.database import db_session, init_db

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_daily_report_data(
    report_date: str | None = None,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Aggregate security posture metrics, alerts, cases, AI runs, and comments for a daily report."""
    init_db(db_path)
    date_label = report_date.strip() if report_date and report_date.strip() else utc_now()[:10]
    generated_at = utc_now()

    with db_session(db_path) as conn:
        sources = int(conn.execute("SELECT COUNT(*) FROM sources").fetchone()[0])
        total_events = int(conn.execute("SELECT COUNT(*) FROM events").fetchone()[0])
        linux_events = int(
            conn.execute("SELECT COUNT(*) FROM events WHERE source_type = 'linux'").fetchone()[0]
        )
        windows_events = int(
            conn.execute("SELECT COUNT(*) FROM events WHERE source_type = 'windows'").fetchone()[0]
        )

        run_status_rows = conn.execute(
            "SELECT status, COUNT(*) AS cnt FROM agent_runs GROUP BY status"
        ).fetchall()
        run_status_counts = {str(r["status"]): int(r["cnt"]) for r in run_status_rows}
        total_runs = sum(run_status_counts.values())

        total_comments = int(conn.execute("SELECT COUNT(*) FROM case_comments").fetchone()[0])

        latest_summaries: dict[int, dict[str, Any]] = {}
        for row in conn.execute(
            """
            SELECT r.alert_id, r.id, r.status, r.model_name, r.summary, r.evidence_ids_json
            FROM agent_runs r
            WHERE r.id = (
                SELECT r2.id FROM agent_runs r2 WHERE r2.alert_id = r.alert_id ORDER BY r2.id DESC LIMIT 1
            )
            """
        ).fetchall():
            latest_summaries[int(row["alert_id"])] = {
                "run_id": int(row["id"]),
                "status": str(row["status"]),
                "model_name": str(row["model_name"]),
                "summary": str(row["summary"] or ""),
                "evidence_ids": [
                    int(x) for x in _safe_json_list(row["evidence_ids_json"]) if str(x).isdigit()
                ],
            }

    queue = list_alert_queue(db_path=db_path)

    # Filter items by report_date only when explicitly requested
    if report_date and report_date.strip():
        target = report_date.strip()
        queue = [
            item
            for item in queue
            if str(item.get("first_seen", "")).startswith(target)
            or str(item.get("last_seen", "")).startswith(target)
            or str(item.get("created_at", "")).startswith(target)
        ]

    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    alert_status_counts = {"open": 0, "in_review": 0, "closed": 0}
    case_status_counts = {"open": 0, "investigating": 0, "closed": 0, "none": 0}
    verdict_counts = {
        "true_positive": 0,
        "false_positive": 0,
        "benign_suspicious": 0,
        "unknown": 0,
        "pending": 0,
    }

    report_items: list[dict[str, Any]] = []
    for item in queue:
        sev = item.get("severity", "low")
        if sev in severity_counts:
            severity_counts[sev] += 1

        astat = item.get("status", "open")
        if astat in alert_status_counts:
            alert_status_counts[astat] += 1

        cstat = item.get("case_status")
        if cstat in case_status_counts:
            case_status_counts[cstat] += 1
        else:
            case_status_counts["none"] += 1

        verdict = item.get("case_verdict")
        if verdict in verdict_counts:
            verdict_counts[verdict] += 1
        else:
            verdict_counts["pending"] += 1

        run_info = latest_summaries.get(int(item["id"]))
        merged_eids = sorted(set(item.get("event_ids", [])) | set(run_info["evidence_ids"] if run_info else []))
        report_items.append(
            {
                "alert_id": int(item["id"]),
                "rule_id": item["rule_id"],
                "rule_title": item["rule_title"],
                "severity": sev,
                "alert_status": astat,
                "host": item.get("host") or "-",
                "username": item.get("username") or "-",
                "src_ip": item.get("src_ip") or "-",
                "first_seen": item.get("first_seen") or "-",
                "last_seen": item.get("last_seen") or "-",
                "alert_summary": item.get("summary") or "",
                "case_id": item.get("case_id"),
                "case_status": cstat or "no_case",
                "verdict": verdict,
                "verdict_label": VERDICT_LABELS.get(verdict or "", "Pending"),
                "close_reason": item.get("case_close_reason") or "-",
                "comment_count": int(item.get("comment_count") or 0),
                "ai_status": run_info["status"] if run_info else "not_run",
                "ai_model": run_info["model_name"] if run_info else "-",
                "ai_summary": run_info["summary"] if run_info else "No AI investigation run recorded yet.",
                "evidence_ids": merged_eids,
            }
        )

    return {
        "report_date": date_label,
        "generated_at": generated_at,
        "filtered_by_date": bool(report_date and report_date.strip()),
        "dataset": {
            "sources": sources,
            "total_events": total_events,
            "linux_events": linux_events,
            "windows_events": windows_events,
        },
        "totals": {
            "alerts": len(report_items),
            "cases_with_records": len(report_items) - case_status_counts["none"],
            "agent_runs": total_runs,
            "comments": total_comments,
        },
        "severity_counts": severity_counts,
        "alert_status_counts": alert_status_counts,
        "case_status_counts": case_status_counts,
        "verdict_counts": verdict_counts,
        "run_status_counts": run_status_counts,
        "items": report_items,
    }


def render_daily_report_html(report_data: dict[str, Any]) -> str:
    """Render the self-contained printable HTML daily security report."""
    env = Environment(
        loader=FileSystemLoader(str(TEMPLATES_DIR)),
        autoescape=select_autoescape(["html", "xml"]),
    )
    template = env.get_template("report_daily.html")
    return template.render(report=report_data, standalone=True)


def _pdf_safe_text(text: str) -> str:
    """Normalize text to ASCII-safe characters and escape PDF literal string delimiters."""
    replacements = {
        "\u2013": "-",
        "\u2014": "--",
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\u2022": "*",
        "\u00a0": " ",
        "\r": " ",
        "\n": " ",
        "\t": " ",
    }
    cleaned = text
    for old, new in replacements.items():
        cleaned = cleaned.replace(old, new)
    ascii_only = cleaned.encode("ascii", errors="replace").decode("ascii")
    return ascii_only.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def render_daily_report_pdf(report_data: dict[str, Any]) -> bytes:
    """Generate a valid multi-page PDF 1.4 daily security report using pure Python."""
    # Page geometry: US Letter (612 x 792 pt)
    margin_left = 42
    top_y = 750
    bottom_y = 48

    # Build logical lines as tuples of (font_key, font_size, text)
    lines: list[tuple[str, int, str]] = []

    def add_line(text: str, font: str = "F1", size: int = 9, width: int = 96) -> None:
        raw = str(text or "")
        wrapped = textwrap.wrap(raw, width=width, break_long_words=True, break_on_hyphens=True) or [""]
        for chunk in wrapped:
            lines.append((font, size, chunk))

    def add_gap(count: int = 1) -> None:
        for _ in range(count):
            lines.append(("F1", 6, ""))

    add_line("Small Office SOC Triage Console - Daily Security Report", font="F2", size=14, width=64)
    add_line(
        f"Report Date: {report_data['report_date']}   |   Generated (UTC): {report_data['generated_at']}",
        font="F1",
        size=9,
    )
    add_line("Mode: Read-only triage report (no automated blocking or destructive actions)", font="F1", size=8)
    add_gap(1)

    ds = report_data["dataset"]
    tot = report_data["totals"]
    sev = report_data["severity_counts"]
    cs = report_data["case_status_counts"]
    vc = report_data["verdict_counts"]
    rs = report_data["run_status_counts"]

    add_line("Executive Summary", font="F2", size=11, width=76)
    add_line(
        f"Sources: {ds['sources']} | Events: {ds['total_events']:,} "
        f"(Linux: {ds['linux_events']:,}, Windows: {ds['windows_events']:,}) | "
        f"Alerts: {tot['alerts']} | Analyst Comments: {tot['comments']}"
    )
    add_line(
        f"Severity -> Critical: {sev['critical']}, High: {sev['high']}, "
        f"Medium: {sev['medium']}, Low: {sev['low']}"
    )
    add_line(
        f"Case Status -> Open: {cs['open']}, Investigating: {cs['investigating']}, "
        f"Closed: {cs['closed']}, No Case: {cs['none']}"
    )
    add_line(
        f"Verdicts -> True Positive: {vc['true_positive']}, False Positive: {vc['false_positive']}, "
        f"Benign (Suspicious): {vc['benign_suspicious']}, Unknown: {vc['unknown']}, Pending: {vc['pending']}"
    )
    add_line(
        f"AI Agent Runs ({tot['agent_runs']}) -> Completed: {rs.get('completed', 0)}, "
        f"Timeout: {rs.get('timeout', 0)}, Fallback: {rs.get('fallback', 0)}"
    )
    add_gap(2)

    add_line("Alert & Case Details", font="F2", size=11, width=76)
    add_gap(1)

    if not report_data["items"]:
        add_line("No alerts matched this report period.", font="F1", size=9)
    else:
        for item in report_data["items"]:
            case_label = f"Case #{item['case_id']}" if item["case_id"] else "No Case"
            add_line(
                f"Alert #{item['alert_id']} [{item['severity'].upper()}] {item['rule_id']} - {item['rule_title']}",
                font="F2",
                size=10,
                width=82,
            )
            add_line(
                f"{case_label} | Case Status: {item['case_status']} | Verdict: {item['verdict_label']} | "
                f"Comments: {item['comment_count']} | AI Run: {item['ai_status']} ({item['ai_model']})"
            )
            add_line(
                f"Host: {item['host']} | User: {item['username']} | Src IP: {item['src_ip']} | "
                f"Window: {item['first_seen']} to {item['last_seen']}"
            )
            if item["close_reason"] and item["close_reason"] != "-":
                add_line(f"Close Reason: {item['close_reason']}")
            add_line(f"Evidence IDs ({len(item['evidence_ids'])}): {item['evidence_ids']}")
            add_line(f"AI Summary: {item['ai_summary']}")
            add_gap(2)

    # Paginate lines cleanly
    pages_content: list[list[tuple[str, int, int, str]]] = []
    current_page: list[tuple[str, int, int, str]] = []
    y = top_y

    for font, size, text in lines:
        leading = int(size * 1.45) if text else 8
        if y - leading < bottom_y and current_page:
            pages_content.append(current_page)
            current_page = []
            y = top_y
        current_page.append((font, size, y, text))
        y -= leading

    if current_page or not pages_content:
        pages_content.append(current_page)

    total_pages = len(pages_content)

    # Assemble PDF objects
    # 1: Catalog, 2: Pages, 3: Helvetica (F1), 4: Helvetica-Bold (F2)
    objects: list[bytes] = []
    objects.append(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")

    page_obj_nums = [5 + i * 2 for i in range(total_pages)]
    kids = " ".join(f"{n} 0 R" for n in page_obj_nums)
    objects.append(f"2 0 obj\n<< /Type /Pages /Kids [{kids}] /Count {total_pages} >>\nendobj\n".encode("ascii"))
    objects.append(b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n")
    objects.append(b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n")

    for idx, page_lines in enumerate(pages_content):
        page_num = 5 + idx * 2
        content_num = page_num + 1

        cmds: list[str] = ["BT"]
        for font, size, line_y, text in page_lines:
            if not text:
                continue
            safe = _pdf_safe_text(text)
            cmds.append(f"/{font} {size} Tf")
            cmds.append(f"1 0 0 1 {margin_left} {line_y} Tm")
            cmds.append(f"({safe}) Tj")

        footer = _pdf_safe_text(
            f"Small Office SOC Triage Console  |  Report {report_data['report_date']}  |  Page {idx + 1} of {total_pages}"
        )
        cmds.append("/F1 8 Tf")
        cmds.append(f"1 0 0 1 {margin_left} 26 Tm")
        cmds.append(f"({footer}) Tj")
        cmds.append("ET")

        stream_bytes = "\n".join(cmds).encode("ascii")
        objects.append(
            f"{page_num} 0 obj\n"
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            f"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> "
            f"/Contents {content_num} 0 R >>\nendobj\n".encode("ascii")
        )
        objects.append(
            f"{content_num} 0 obj\n<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
            + stream_bytes
            + b"\nendstream\nendobj\n"
        )

    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: list[int] = [0]
    for obj in objects:
        offsets.append(len(out))
        out.extend(obj)

    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    out.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))

    out.extend(
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return bytes(out)
