"""Basic FastAPI web console to display Day 1 SOC alerts."""

from __future__ import annotations

import json
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from urllib.parse import quote

from fastapi import FastAPI, Form, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates

from app.agent import AgentConfig, investigate_alert
from app.ai_config import (
    clear_runtime_ai_config,
    get_public_ai_status,
    set_runtime_ai_config,
)
from app.auth import (
    PUBLIC_PATHS,
    SESSION_COOKIE_NAME,
    create_session_token,
    load_auth_settings,
    login_rate_limiter,
    sanitize_next_url,
    verify_credentials,
    verify_session_token,
)
from app.console import (
    CLOSE_REASON_SUGGESTIONS,
    VERDICT_LABELS,
    add_case_comment,
    create_or_get_case_for_alert,
    get_case_detail,
    list_alert_queue,
    update_case_triage,
)
from app.database import db_session, init_db
from app.models import CaseCommentCreate, CaseTriageUpdate
from app.reports import (
    build_daily_report_data,
    render_daily_report_html,
    render_daily_report_pdf,
)

logger = logging.getLogger("soc_console")
TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    init_db()
    cfg = load_auth_settings()
    if cfg.enabled and not (cfg.password_hash or cfg.password_plain):
        logger.warning(
            "SOC_AUTH_ENABLED=true but neither SOC_ANALYST_PASSWORD nor SOC_ANALYST_PASSWORD_HASH is set; logins will fail closed."
        )
    yield


app = FastAPI(
    title="Small Office SOC Triage Console (Day 4)",
    description="Alert queue, case investigation, timeline, evidence viewer, verdicts/comments, daily reports, and env-configured analyst auth.",
    version="0.4.0",
    lifespan=lifespan,
)
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))


@app.middleware("http")
async def security_and_auth_middleware(request: Request, call_next: Any) -> Response:
    cfg = load_auth_settings()
    path = request.url.path

    def _apply_headers(resp: Response) -> Response:
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("Referrer-Policy", "same-origin")
        if path == "/login" or path.startswith("/api/"):
            resp.headers["Cache-Control"] = "no-store"
        return resp

    if cfg.enabled and path not in PUBLIC_PATHS:
        token = request.cookies.get(SESSION_COOKIE_NAME)
        payload = verify_session_token(token, settings=cfg)
        if payload is None:
            if path.startswith("/api/"):
                return _apply_headers(
                    JSONResponse({"detail": "Authentication required."}, status_code=401)
                )
            next_target = path
            if request.url.query:
                next_target = f"{path}?{request.url.query}"
            return _apply_headers(
                RedirectResponse(
                    url=f"/login?next={quote(sanitize_next_url(next_target), safe='/?=&')}",
                    status_code=303,
                )
            )
        request.state.user = payload["u"]

    response = await call_next(request)
    return _apply_headers(response)

SEVERITY_ORDER = """
    CASE severity
        WHEN 'critical' THEN 1
        WHEN 'high' THEN 2
        WHEN 'medium' THEN 3
        ELSE 4
    END
"""


def fetch_stats() -> dict[str, int]:
    with db_session() as conn:
        sources = conn.execute("SELECT COUNT(*) FROM sources").fetchone()[0]
        total_events = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        linux_events = conn.execute(
            "SELECT COUNT(*) FROM events WHERE source_type = 'linux'"
        ).fetchone()[0]
        windows_events = conn.execute(
            "SELECT COUNT(*) FROM events WHERE source_type = 'windows'"
        ).fetchone()[0]
        total_alerts = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        high_alerts = conn.execute(
            "SELECT COUNT(*) FROM alerts WHERE severity = 'high'"
        ).fetchone()[0]
        critical_alerts = conn.execute(
            "SELECT COUNT(*) FROM alerts WHERE severity = 'critical'"
        ).fetchone()[0]

    return {
        "sources": int(sources),
        "total_events": int(total_events),
        "linux_events": int(linux_events),
        "windows_events": int(windows_events),
        "total_alerts": int(total_alerts),
        "high_alerts": int(high_alerts),
        "critical_alerts": int(critical_alerts),
    }


def fetch_alerts(severity: str | None = None) -> list[dict[str, Any]]:
    params: tuple[Any, ...] = ()
    where_clause = ""
    if severity:
        where_clause = "WHERE severity = ?"
        params = (severity.lower(),)

    with db_session() as conn:
        rows = conn.execute(
            f"""
            SELECT id, alert_uid, rule_id, rule_title, severity, status,
                   host, username, src_ip, first_seen, last_seen,
                   event_count, event_ids_json, summary, created_at
            FROM alerts
            {where_clause}
            ORDER BY {SEVERITY_ORDER}, last_seen DESC, id DESC
            """,
            params,
        ).fetchall()

    results: list[dict[str, Any]] = []
    for row in rows:
        item = dict(row)
        item["event_ids"] = json.loads(item.pop("event_ids_json"))
        results.append(item)
    return results


def fetch_agent_runs(alert_id: int | None = None) -> list[dict[str, Any]]:
    params: tuple[Any, ...] = ()
    where_clause = ""
    if alert_id is not None:
        where_clause = "WHERE alert_id = ?"
        params = (alert_id,)

    with db_session() as conn:
        rows = conn.execute(
            f"""
            SELECT id, alert_id, model_name, status, tool_calls_json,
                   evidence_ids_json, summary, duration_ms, created_at
            FROM agent_runs
            {where_clause}
            ORDER BY id DESC
            """,
            params,
        ).fetchall()

    results: list[dict[str, Any]] = []
    for row in rows:
        item = dict(row)
        item["tool_calls"] = json.loads(item.pop("tool_calls_json"))
        item["evidence_ids"] = json.loads(item.pop("evidence_ids_json"))
        results.append(item)
    return results


def fetch_cases() -> list[dict[str, Any]]:
    with db_session() as conn:
        rows = conn.execute(
            """
            SELECT id, alert_id, title, status, verdict,
                   close_reason, analyst_notes, created_at, updated_at
            FROM cases
            ORDER BY id DESC
            """
        ).fetchall()
    return [dict(row) for row in rows]


@app.get("/health")
def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "stage": "day2",
        "version": "1.0.0",
        "day3_enabled": True,
        "day4_enabled": True,
        "day5_enabled": True,
    }


@app.get("/api/ai-status")
def api_ai_status() -> dict[str, Any]:
    return get_public_ai_status()


@app.get("/ai-setup", response_class=HTMLResponse)
def ai_setup_page(
    request: Request,
    saved: int = Query(default=0),
    cleared: int = Query(default=0),
    error: str | None = Query(default=None),
) -> HTMLResponse:
    return templates.TemplateResponse(
        request=request,
        name="ai_setup.html",
        context={
            "status": get_public_ai_status(),
            "flash": {"saved": bool(saved), "cleared": bool(cleared), "error": error},
        },
    )


@app.post("/ai-setup")
def ai_setup_submit(
    request: Request,
    provider: str = Form(default="ollama"),
    model_name: str = Form(default=""),
    api_key: str = Form(default=""),
) -> Response:
    try:
        set_runtime_ai_config(provider=provider, model_name=model_name, api_key=api_key)
    except ValueError as exc:
        return templates.TemplateResponse(
            request=request,
            name="ai_setup.html",
            status_code=400,
            context={
                "status": get_public_ai_status(),
                "flash": {"saved": False, "cleared": False, "error": str(exc)},
            },
        )
    return RedirectResponse(url="/ai-setup?saved=1", status_code=303)


@app.post("/ai-setup/clear")
def ai_setup_clear() -> RedirectResponse:
    clear_runtime_ai_config()
    return RedirectResponse(url="/ai-setup?cleared=1", status_code=303)


@app.post("/cases/{case_id}/investigate")
def case_run_ai_triage(case_id: int) -> RedirectResponse:
    detail = get_case_detail(case_id)
    if detail is None:
        raise HTTPException(status_code=404, detail=f"Case #{case_id} not found.")
    cfg = AgentConfig.from_env()
    investigate_alert(int(detail["alert"]["id"]), config=cfg)
    return RedirectResponse(url=f"/cases/{case_id}?saved=1", status_code=303)


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request, next: str = Query(default="/")) -> HTMLResponse:
    safe_next = sanitize_next_url(next)
    return templates.TemplateResponse(
        request=request,
        name="login.html",
        context={"error": None, "next_url": safe_next},
    )


@app.post("/login")
def login_submit(
    request: Request,
    username: str = Form(default=""),
    password: str = Form(default=""),
    next: str = Form(default="/"),
) -> Response:
    cfg = load_auth_settings()
    safe_next = sanitize_next_url(next)
    client_ip = request.client.host if request.client else "unknown"

    if login_rate_limiter.is_limited(client_ip, cfg.max_login_attempts, cfg.lockout_window_seconds):
        return templates.TemplateResponse(
            request=request,
            name="login.html",
            status_code=429,
            context={
                "error": "Too many failed login attempts. Please wait a few minutes and try again.",
                "next_url": safe_next,
            },
        )

    if not verify_credentials(username, password, settings=cfg):
        login_rate_limiter.record_failure(client_ip, cfg.lockout_window_seconds)
        return templates.TemplateResponse(
            request=request,
            name="login.html",
            status_code=401,
            context={
                "error": "Invalid username or password.",
                "next_url": safe_next,
            },
        )

    login_rate_limiter.reset(client_ip)
    token = create_session_token(cfg.username, settings=cfg)
    resp = RedirectResponse(url=safe_next, status_code=303)
    resp.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        max_age=cfg.session_ttl_seconds,
        httponly=True,
        samesite="lax",
        secure=cfg.cookie_secure,
        path="/",
    )
    return resp


@app.post("/logout")
@app.get("/logout")
def logout() -> RedirectResponse:
    resp = RedirectResponse(url="/login", status_code=303)
    resp.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
    return resp


@app.get("/api/stats")
def api_stats() -> dict[str, int]:
    return fetch_stats()


@app.get("/api/alerts")
def api_alerts(
    severity: str | None = Query(default=None, pattern="^(low|medium|high|critical)$")
) -> list[dict[str, Any]]:
    return fetch_alerts(severity=severity)


@app.get("/api/agent-runs")
def api_agent_runs() -> list[dict[str, Any]]:
    return fetch_agent_runs()


@app.get("/api/alerts/{alert_id}/agent-runs")
def api_alert_agent_runs(alert_id: int) -> list[dict[str, Any]]:
    return fetch_agent_runs(alert_id=alert_id)


@app.get("/api/cases")
def api_cases() -> list[dict[str, Any]]:
    return fetch_cases()


@app.get("/api/cases/{case_id}")
def api_case_detail(case_id: int) -> dict[str, Any]:
    detail = get_case_detail(case_id)
    if detail is None:
        raise HTTPException(status_code=404, detail=f"Case #{case_id} not found.")
    return detail


@app.patch("/api/cases/{case_id}")
def api_update_case_triage(case_id: int, payload: CaseTriageUpdate) -> dict[str, Any]:
    try:
        return update_case_triage(
            case_id=case_id,
            status=payload.status,
            verdict=payload.verdict,
            close_reason=payload.close_reason,
            analyst_notes=payload.analyst_notes,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/cases/{case_id}/comments")
def api_add_case_comment(case_id: int, payload: CaseCommentCreate) -> Response:
    try:
        result = add_case_comment(case_id=case_id, body=payload.body, author=payload.author)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    status_code = 201 if result["created"] else 200
    return Response(content=json.dumps(result), media_type="application/json", status_code=status_code)


@app.get("/api/reports/daily")
def api_daily_report(date: str | None = Query(default=None, pattern=r"^\d{4}-\d{2}-\d{2}$")) -> dict[str, Any]:
    return build_daily_report_data(report_date=date)


@app.get("/", response_class=HTMLResponse)
def alerts_page(
    request: Request,
    severity: str | None = Query(default=None),
    status: str | None = Query(default=None),
    q: str | None = Query(default=None),
) -> HTMLResponse:
    stats = fetch_stats()
    all_rows = list_alert_queue()
    queue_counts = {
        "open": sum(1 for r in all_rows if r["status"] == "open"),
        "in_review": sum(1 for r in all_rows if r["status"] == "in_review"),
        "closed": sum(1 for r in all_rows if r["status"] == "closed"),
    }
    filtered = list_alert_queue(severity=severity, status=status, q=q)
    return templates.TemplateResponse(
        request=request,
        name="alerts.html",
        context={
            "stats": stats,
            "alerts": filtered,
            "queue_counts": queue_counts,
            "auth_enabled": load_auth_settings().enabled,
            "filters": {
                "severity": (severity or "").lower(),
                "status": (status or "").lower(),
                "q": q or "",
            },
        },
    )


@app.post("/alerts/{alert_id}/case")
def open_or_create_case(alert_id: int) -> RedirectResponse:
    try:
        case_id = create_or_get_case_for_alert(alert_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return RedirectResponse(url=f"/cases/{case_id}", status_code=303)


def _render_case_page(
    request: Request,
    case_id: int,
    flash: dict[str, Any],
    status_code: int = 200,
) -> HTMLResponse:
    detail = get_case_detail(case_id)
    if detail is None:
        raise HTTPException(status_code=404, detail=f"Case #{case_id} not found.")
    return templates.TemplateResponse(
        request=request,
        name="case_detail.html",
        status_code=status_code,
        context={
            **detail,
            "flash": flash,
            "verdict_options": list(VERDICT_LABELS.items()),
            "close_reasons": CLOSE_REASON_SUGGESTIONS,
        },
    )


@app.get("/cases/{case_id}", response_class=HTMLResponse)
def case_detail_page(
    request: Request,
    case_id: int,
    saved: int = Query(default=0),
    comment: str | None = Query(default=None),
    error: str | None = Query(default=None),
) -> HTMLResponse:
    return _render_case_page(
        request,
        case_id,
        flash={"saved": bool(saved), "comment": comment, "error": error},
    )


@app.post("/cases/{case_id}/triage")
def case_triage_form(
    request: Request,
    case_id: int,
    status: str = Form(...),
    verdict: str = Form(default=""),
    close_reason: str = Form(default=""),
) -> Response:
    try:
        update_case_triage(
            case_id=case_id,
            status=status,
            verdict=verdict or None,
            close_reason=close_reason or None,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        return _render_case_page(
            request,
            case_id,
            flash={"saved": False, "comment": None, "error": str(exc)},
            status_code=400,
        )
    return RedirectResponse(url=f"/cases/{case_id}?saved=1", status_code=303)


@app.post("/cases/{case_id}/comments")
def case_comment_form(
    request: Request,
    case_id: int,
    body: str = Form(default=""),
    author: str = Form(default="analyst"),
) -> Response:
    try:
        result = add_case_comment(case_id=case_id, body=body, author=author)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        return _render_case_page(
            request,
            case_id,
            flash={"saved": False, "comment": None, "error": str(exc)},
            status_code=400,
        )
    tag = "duplicate" if result["duplicate"] else "added"
    return RedirectResponse(url=f"/cases/{case_id}?comment={tag}", status_code=303)


@app.get("/reports/daily", response_class=HTMLResponse)
def daily_report_page(
    request: Request,
    date: str | None = Query(default=None, pattern=r"^\d{4}-\d{2}-\d{2}$"),
) -> HTMLResponse:
    report = build_daily_report_data(report_date=date)
    return templates.TemplateResponse(
        request=request,
        name="report_daily.html",
        context={"report": report, "standalone": False},
    )


@app.get("/reports/daily.html")
def download_daily_report_html(
    date: str | None = Query(default=None, pattern=r"^\d{4}-\d{2}-\d{2}$"),
) -> Response:
    report = build_daily_report_data(report_date=date)
    html = render_daily_report_html(report)
    filename = f"soc-daily-report-{report['report_date']}.html"
    return Response(
        content=html,
        media_type="text/html; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.get("/reports/daily.pdf")
def download_daily_report_pdf(
    date: str | None = Query(default=None, pattern=r"^\d{4}-\d{2}-\d{2}$"),
) -> Response:
    report = build_daily_report_data(report_date=date)
    pdf_bytes = render_daily_report_pdf(report)
    filename = f"soc-daily-report-{report['report_date']}.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
