# Small Office Agentic SOC Triage Console — Day 1 to Day 4

Ye project ka **Day 1–4** version hai (read-only, synthetic 20K logs, SQLite, Sigma-style rules, local Ollama `qwen3.5:4b` triage agent, alert queue, case pages, timeline, evidence viewer, verdicts/comments, daily HTML/PDF reports, Docker Compose, env-based analyst login, aur detection accuracy table).

## Day 4 Quick Commands (PowerShell)
```powershell
# 1. Generate .env from template (never commit .env!)
Copy-Item .env.example .env
# Generate strong secret & optional PBKDF2 password hash:
python -c "import secrets; print(secrets.token_urlsafe(32))"
python -m app.auth hash-password

# 2. Generate detection accuracy table from actual planted ground truth
python -m scripts.evaluate_accuracy

# 3. Run all Day 1-4 automated tests
python -m pytest -v

# 4. Run with Docker Compose (requires Docker Desktop running; binds to 127.0.0.1:8000 only)
docker compose up --build
# Optional containerized Ollama (only if host Ollama is not installed):
docker compose --profile bundled-ollama up --build
```

## Folder Structure
```text
soc-triage-console/
├── app/
│   ├── database.py      # SQLite connection + 6 tables schema (sources, events, alerts, cases, agent_runs, case_comments)
│   ├── models.py        # Pydantic data models
│   ├── ingest.py        # Raw Linux & Windows logs -> SQLite (raw logs untouched)
│   ├── detector.py      # Sigma-style YAML rule engine (read-only)
│   ├── tools.py         # Day 2: 4 read-only investigation tools + allowlisted tool schemas
│   ├── agent.py         # Day 2: Local Ollama qwen3.5:4b agent + limits + timeout + fallback
│   ├── console.py       # Day 3: Alert queue, case details, timeline, evidence, verdicts & deduped comments
│   ├── reports.py       # Day 3: Daily security report builder (HTML + pure-Python PDF 1.4)
│   ├── main.py          # FastAPI server + HTML pages + JSON APIs
│   └── templates/
│       ├── alerts.html       # Alert Queue with severity/status/search filters
│       ├── case_detail.html  # Case page, AI summary, tool trace, triage form, comments, timeline & raw evidence
│       └── report_daily.html # Printable daily security report (HTML)
├── rules/
│   ├── linux_brute_force_success.yml
│   ├── new_admin_user.yml
│   └── windows_suspicious_powershell.yml
├── scripts/
│   ├── generate_logs.py # Exact 20,000 synthetic logs (10K Linux + 10K Windows)
│   ├── run_day1.py      # Ek command me DB + generate + ingest + detect
│   └── run_day2.py      # Day 2: Local Qwen agent runs + fallback + case creation
├── tests/
│   ├── test_day1.py     # Day 1 automated verification tests
│   ├── test_day2.py     # Day 2 tools, limits, timeout, fallback & API tests
│   └── test_day3.py     # Day 3 queue, case page, sync/validation, comments, HTML/PDF report tests
└── data/
    ├── raw/             # linux_auth.log, windows_events.jsonl (preserved)
    ├── ground_truth/    # incidents.json (injected attack ground truth)
    ├── ip_reputation.json # Day 2: Local offline IP reputation dataset
    └── soc.db           # SQLite database
```

## Day 2 Investigation Tools (Strictly Read-Only)
- `search_logs` — SQLite me normalized & raw logs search (`event_ids` direct fetch, `host`, `username`, `src_ip`, comma-separated `event_type`, aur ranked multi-token `query`).
- `lookup_ip_reputation` — Local offline file `data/ip_reputation.json` + event count check (no internet calls; `evidence_ids` elevated/suspicious events par focused rakhta hai).
- `lookup_process_tree` — Host par execution / PowerShell / `sudo` / account privilege timeline (suspicious PowerShell indicators priority pe).
- `search_past_cases` — SQLite `cases` table me matching rule/host/user ke purane cases search.

## Day 2 Guardrails & Reliability Tuning
- **Max tool calls:** `AGENT_MAX_TOOL_CALLS` (default `6`). Extra tool calls skip karke trace me record hote hain.
- **Timeout:** `AGENT_TIMEOUT_SECONDS` (default `180`, aur `AGENT_HTTP_TIMEOUT_SECONDS` default same as `AGENT_TIMEOUT_SECONDS`). CPU-only `qwen3.5:4b` ke liye safe default; timeout hone par `status="timeout"` save hota hai aur fallback chalta hai.
- **Warm model & compact context:** `OLLAMA_KEEP_ALIVE` (`10m`), `OLLAMA_NUM_CTX` (`3072`), `OLLAMA_NUM_PREDICT` (`256`) taaki har alert par 16s cold-load delay na aaye.
- **Fallback (deduplicated):** Ollama band/unreachable/error hone par deterministic read-only fallback chalta hai (`status="fallback"`), pehle se executed tools ko skip karke remaining budget use karta hai, aur `cases` table me row **phir bhi create** hoti hai.
- **No destructive actions:** Koi blocking, killing, ya host modification nahi hota.

## Run Kaise Karein (PowerShell)

1. Project folder me jao:
```powershell
cd C:\Users\91943\.gemini\antigravity\scratch\soc-triage-console
```

2. (Optional) Virtual environment banana chahte ho to:
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```
*(Aapke system Python par `fastapi`, `uvicorn`, `pyyaml`, `jinja2`, `pydantic`, `pytest` already installed hain.)*

3. Day 1 pipeline chalao (DB init -> 20K logs -> ingest -> detect):
```powershell
python -m scripts.run_day1
```

4. Day 2 agent chalao (local Ollama `qwen3.5:4b` pehle se running hona chahiye):
```powershell
python -m scripts.run_day2
# Fallback-only test mode (bina Ollama ke):
python -m scripts.run_day2 --fallback-only --force
# Single alert + custom limits:
python -m scripts.run_day2 --alert-id 1 --max-tool-calls 4 --timeout 45 --force
```

5. Automated tests run karo:
```powershell
python -m pytest -v
```

6. FastAPI web UI start karo (local-only `127.0.0.1`):
```powershell
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

7. Browser me kholo:
- Alert Queue UI (filters + Open Case): http://127.0.0.1:8000
- Case Detail Page (example): http://127.0.0.1:8000/cases/4
- Daily Security Report (HTML): http://127.0.0.1:8000/reports/daily
- Daily Report Downloads: http://127.0.0.1:8000/reports/daily.html | http://127.0.0.1:8000/reports/daily.pdf
- Alerts JSON API: http://127.0.0.1:8000/api/alerts
- Agent Runs JSON API (Day 2): http://127.0.0.1:8000/api/agent-runs
- Alert Agent Runs JSON API (Day 2): http://127.0.0.1:8000/api/alerts/1/agent-runs
- Cases JSON API (Day 2/3): http://127.0.0.1:8000/api/cases | http://127.0.0.1:8000/api/cases/4
- Daily Report JSON API (Day 3): http://127.0.0.1:8000/api/reports/daily
- Stats JSON API: http://127.0.0.1:8000/api/stats
- Health Check: http://127.0.0.1:8000/health
