# Small Office Agentic SOC Triage Console (`v1.0.0`)

An installable, **read-only**, beginner-friendly SOC triage console for a small office. It ingests 20,000 synthetic Linux and Windows logs into SQLite, raises alerts using Sigma-style YAML rules, investigates alerts using a local Ollama model (`qwen3.5:4b`) — or a reviewer's own OpenRouter / NVIDIA NIM API key via the **AI Setup** screen — and provides an analyst web console with case pages, timelines, raw evidence viewing, verdicts, deduplicated comments, and daily HTML/PDF security reports.

> **Safety Guarantee:** Synthetic logs only. All investigation tools are strictly read-only (`SELECT` queries and local offline IP lookup). Closing a case never blocks IPs, kills processes, or modifies hosts.

---

## Architecture Overview

```text
Synthetic Raw Logs (20,000 events: 10K Linux + 10K Windows)
   └── data/raw/linux_auth.log & windows_events.jsonl (preserved untouched)
          │
          ▼
SQLite Ingestion (app/ingest.py, idempotent INSERT OR IGNORE)
   └── data/soc.db (6 tables: sources, events, alerts, cases, agent_runs, case_comments)
          │
          ▼
Sigma-Style YAML Rule Engine (rules/*.yml + app/detector.py)
   └── 3 rules → 4 alerts matching ground truth (data/ground_truth/incidents.json)
          │
          ▼
AI Triage Agent (app/agent.py + app/tools.py + app/ai_config.py)
   ├── Local default: Ollama qwen3.5:4b
   ├── Hosted BYOK: OpenRouter / NVIDIA NIM (in-memory API key only)
   ├── 4 read-only tools: search_logs, lookup_ip_reputation, lookup_process_tree, search_past_cases
   └── Hard tool-call limits, timeouts, and deterministic fallback (always creates case)
          │
          ▼
FastAPI Web Console (app/main.py + app/templates/*)
   ├── /login & /logout (env-configured PBKDF2 / HMAC session auth + rate limiting)
   ├── / (Alert Queue with severity, status & search filters)
   ├── /cases/{id} (AI summary, tool trace, triage form, comments, timeline, raw evidence)
   ├── /ai-setup (Switch between Ollama / OpenRouter / NVIDIA NIM; keys never saved to disk)
   └── /reports/daily (.html & pure-Python multi-page .pdf downloads)
```

---

## Prerequisites

- **Option A — Local Python (Windows / macOS / Linux):**
  - Python `3.10+`
  - Optional: [Ollama](https://ollama.com) with `qwen3.5:4b` pulled (`ollama pull qwen3.5:4b`)
- **Option B — Docker Compose:**
  - Docker Desktop (running) with Docker Compose v2/v5+

---

## Installation

### Option A: Local Python (PowerShell)

```powershell
cd soc-triage-console

# 1. Create and activate a virtual environment (recommended)
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# 2. Configure environment variables (never commit .env)
Copy-Item .env.example .env
# Generate a session secret and optional PBKDF2 password hash:
python -c "import secrets; print(secrets.token_urlsafe(32))"
python -m app.auth hash-password

# 3. Initialize DB, generate 20K synthetic logs, ingest, and run detection
python -m scripts.run_day1

# 4. Run AI triage (local Ollama qwen3.5:4b must be running) OR fast fallback mode
python -m scripts.run_day2 --max-tool-calls 6 --timeout 240
# Or without waiting for Ollama:
# python -m scripts.run_day2 --fallback-only

# 5. Start the web console (local-only 127.0.0.1 binding)
$env:SOC_AUTH_ENABLED = "true"
$env:SOC_ANALYST_USERNAME = "analyst"
$env:SOC_ANALYST_PASSWORD = "your-strong-local-password"
$env:SOC_SESSION_SECRET = "your-random-32-byte-secret"
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

*(For quick local testing without login, set `$env:SOC_AUTH_ENABLED = "false"`.)*

### Option B: Docker Compose (Recommended for Installable Stack)

```powershell
cd soc-triage-console

# 1. Create .env from template and set SOC_ANALYST_PASSWORD (or _HASH) & SOC_SESSION_SECRET
Copy-Item .env.example .env

# 2. Make sure Docker Desktop is running, then build and start (binds to 127.0.0.1:8000 only)
docker compose up --build
```

- Persistent SQLite storage lives in the named Docker volume `soc_data` mounted at **`/data/soc.db`** (separate from `/app/data/raw/`, so sample logs are never shadowed).
- By default the container reaches **host Ollama** at `http://host.docker.internal:11434` (`qwen3.5:4b`), so you do **not** have to re-download the model.
- On a clean machine without host Ollama, opt in to containerized Ollama with:
  ```powershell
  docker compose --profile bundled-ollama up --build
  ```

---

## Configuration (`.env` / Environment Variables)

See [.env.example](.env.example) for the complete template. **Never commit `.env` or hardcode secrets.**

| Variable | Default | Purpose |
|---|---|---|
| `SOC_PORT` | `8000` | Host port bound strictly to `127.0.0.1` |
| `SOC_AUTH_ENABLED` | `true` | Enable analyst login & session cookie enforcement |
| `SOC_ANALYST_USERNAME` | `analyst` | Analyst login username |
| `SOC_ANALYST_PASSWORD` | *(empty)* | Plain password for local dev (fails closed if both password & hash are empty) |
| `SOC_ANALYST_PASSWORD_HASH` | *(empty)* | Preferred salted PBKDF2-HMAC-SHA256 hash (`python -m app.auth hash-password`) |
| `SOC_SESSION_SECRET` | *(required in Compose)* | HMAC-SHA256 cookie signing secret (generate via `secrets.token_urlsafe(32)`) |
| `SOC_COOKIE_SECURE` | `false` | Set `true` on HTTPS deployments |
| `SOC_DB_PATH` | `data/soc.db` (`/data/soc.db` in Docker) | SQLite database file location |
| `SOC_LOAD_SAMPLE_DATA` | `true` | Auto-ingest 20K sample logs & run rules idempotently at container startup |
| `SOC_RUN_INITIAL_TRIAGE` | `false` | Set `true` to auto-create deterministic fallback cases at container startup |
| `OLLAMA_BASE_URL` | `http://127.0.0.1:11434` | Ollama endpoint (`http://host.docker.internal:11434` in Docker) |
| `OLLAMA_MODEL` | `qwen3.5:4b` | Local Ollama model name |
| `AGENT_MAX_TOOL_CALLS` | `6` | Hard per-alert tool-call limit |
| `AGENT_TIMEOUT_SECONDS` | `180` | Overall per-alert timeout (falls back cleanly if exceeded) |
| `OLLAMA_KEEP_ALIVE` | `10m` | Keeps Ollama warm across alerts |
| `SOC_AI_PROVIDER` | `ollama` | Optional startup provider (`ollama`, `openrouter`, `nvidia_nim`) |
| `SOC_AI_MODEL` | *(provider default)* | Optional model override for cloud provider |
| `OPENROUTER_API_KEY` | *(empty)* | Optional env key for OpenRouter (never hardcoded) |
| `NVIDIA_NIM_API_KEY` | *(empty)* | Optional env key for NVIDIA NIM (never hardcoded) |

---

## Using the Console

1. Open **http://127.0.0.1:8000** and sign in at `/login`.
2. **Alert Queue (`/`):** Filter by severity, alert status (`open` / `in_review` / `closed`), or search (`host`, `user`, `IP`, `rule`). Click **Open Case** (or **Create Case**).
3. **Case Page (`/cases/{id}`):**
   - Review alert metadata and the latest AI investigation summary (with expandable tool-call trace).
   - Click **Run AI Triage (Active Provider)** to re-run triage using Ollama, OpenRouter, or NVIDIA NIM.
   - Update **Case Status** (`open` ↔ `open`, `investigating` ↔ `in_review`, `closed` ↔ `closed`), **Verdict**, and **Closing Reason** (closing requires both verdict and closing reason).
   - Post timestamped **Analyst Comments** (exact duplicate comments are automatically ignored).
   - Inspect the chronological **Event Timeline** and untouched original logs in the **Evidence Viewer**. Missing referenced evidence IDs are flagged automatically.
4. **AI Setup (`/ai-setup`):** Switch between local Ollama, OpenRouter, or NVIDIA NIM and enter your own API key. Keys stay in **server memory only**, are never saved to SQLite or disk, never logged, and never echoed back. Click **Clear Key & Reset to Default** anytime.
5. **Daily Security Report (`/reports/daily`):** View in browser or download self-contained HTML (`/reports/daily.html`) and multi-page PDF (`/reports/daily.pdf`).

### Helpful CLI Commands

```powershell
# Run full Day 1-5 automated test suite
python -m pytest -v

# Recompute detection accuracy table from actual SQLite alerts & ground truth
python -m scripts.evaluate_accuracy

# Build clean release ZIP (strictly excludes .env, .venv, *.db, caches)
python -m scripts.build_release
```

---

## Public HTTPS Hosting Guide (Render / Railway)

A ready-to-use Render Blueprint is included at [`render.yaml`](render.yaml) (using `Dockerfile`, `healthCheckPath: /health`, and `SOC_COOKIE_SECURE=true`).

1. Push this repository (without `.env` or `data/*.db`) to GitHub.
2. In Render (or Railway), create a **New Web Service / Blueprint** pointing to the repo.
3. Set environment variables in the platform dashboard (never commit them):
   - `SOC_AUTH_ENABLED=true` (or `false` if reviewers should access the public demo directly without logging in)
   - `SOC_ANALYST_USERNAME`, `SOC_ANALYST_PASSWORD_HASH` (or `SOC_ANALYST_PASSWORD`), `SOC_SESSION_SECRET`
   - `SOC_COOKIE_SECURE=true`
   - `SOC_LOAD_SAMPLE_DATA=true`
   - `SOC_RUN_INITIAL_TRIAGE=true` (recommended on hosted instances so all 4 cases are populated immediately on boot!)
4. After deployment, share the public `https://...` URL. Reviewers can visit `/ai-setup` to enter their own **OpenRouter** or **NVIDIA NIM** API key without touching source code.

---

## Detection Accuracy (Synthetic Dataset)

Generated by `python -m scripts.evaluate_accuracy` against `data/ground_truth/incidents.json` (see [`docs/accuracy_day4.md`](docs/accuracy_day4.md)):

| Rule ID | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| `soc-rule-001` (Brute force + success) | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| `soc-rule-002` (New admin user — Linux & Windows) | 2 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| `soc-rule-003` (Suspicious PowerShell) | 1 | 0 | 0 | 1.00 | 1.00 | 1.00 |
| **TOTAL** | **4** | **0** | **0** | **1.00** | **1.00** | **1.00** |

**Honest Limitation:** These `1.00` scores reflect a clean synthetic dataset (20,000 events with 4 planted incidents and 2 benign lookalikes). On real small-office logs, expect occasional false positives from repeated password typos during rotation, approved IT admin onboarding, or legacy base64 scripts.

---

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `uvicorn` / `pytest` not recognized on Windows | Python `Scripts` folder is not on `PATH` | Run `python -m uvicorn ...` and `python -m pytest -v` |
| `failed to connect to the docker API ... dockerDesktopLinuxEngine` | Docker Desktop is not running | Open Docker Desktop, wait until Engine is running, then run `docker compose up --build` |
| `RuntimeError: Form data requires "python-multipart"` | Old environment missing dependency | Run `pip install -r requirements.txt` (includes `python-multipart>=0.0.9`) |
| Ollama `qwen3.5:4b` takes ~2 min or times out | Model running on `100% CPU` | Pass `--timeout 240`, keep `OLLAMA_KEEP_ALIVE=10m`, or use `--fallback-only` |
| `401 Invalid username or password` on `/login` | Neither `SOC_ANALYST_PASSWORD` nor `_HASH` is set (fails closed) | Set one in `.env` and restart the server |
| `429 Too many failed login attempts` | Rate limiter triggered after repeated wrong passwords | Wait `SOC_LOGIN_WINDOW_SECONDS` (default 5 min) or restart process |
| Container cannot reach host Ollama | Wrong URL inside container | Keep `OLLAMA_BASE_URL=http://host.docker.internal:11434` and verify host Ollama is running |

---

## Uninstall / Cleanup

```powershell
# Stop Docker containers and remove persistent volumes (deletes DB data!)
docker compose down -v

# Remove local virtual environment, .env secrets, and generated DB
Remove-Item -Recurse -Force .venv -ErrorAction SilentlyContinue
Remove-Item -Force .env, data\soc.db, data\soc.db-shm, data\soc.db-wal -ErrorAction SilentlyContinue
```

---

## Project Documents
- [`CHANGELOG.md`](CHANGELOG.md) — Version history (`v0.1.0` → `v1.0.0`)
- [`docs/accuracy_day4.md`](docs/accuracy_day4.md) — Detailed accuracy report & FP/FN notes
- [`docs/demo_script.md`](docs/demo_script.md) — 6–7 minute demo video script
- [`docs/reviewer_summary.md`](docs/reviewer_summary.md) — Final reviewer submission summary
