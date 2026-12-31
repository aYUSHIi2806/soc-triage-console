# Changelog

All notable changes to **Small Office Agentic SOC Triage Console** are documented in this file.

## [1.0.0] — Day 5 Final Release (2026-12-31)
### Added
- **AI Provider Setup Screen (`/ai-setup`, `/ai-setup/clear`, `/api/ai-status`)** supporting local Ollama (default) plus bring-your-own-key **OpenRouter** and **NVIDIA NIM** modes. API keys stay strictly in server memory and are never saved to disk, logged, or echoed back.
- OpenAI-compatible tool-calling adapter (`call_openai_compat_chat`) with `tool_call_id` mapping for OpenRouter / NVIDIA NIM while preserving all tool-call limits, timeouts, and deterministic fallback guarantees.
- **Run AI Triage** action button on case detail pages (`POST /cases/{case_id}/investigate`).
- Production-ready [`render.yaml`](render.yaml) HTTPS deployment blueprint, finalized [`README.md`](README.md), [`docs/demo_script.md`](docs/demo_script.md), [`docs/reviewer_summary.md`](docs/reviewer_summary.md), and reproducible clean ZIP builder (`scripts/build_release.py`).
- Day 5 automated tests (`tests/test_day5.py`) covering provider switching, API key non-exposure, OpenRouter/NVIDIA NIM tool calling, reset, and case investigation route.

## [0.4.0] — Day 4 (2026-12-30)
### Added
- `Dockerfile` (non-root user, persistent `/data/soc.db` volume, stdlib `HEALTHCHECK`), `docker-compose.yml` (local-only `127.0.0.1:8000`, host Ollama bridge, optional `bundled-ollama` profile), `.dockerignore`, and `.env.example`.
- Idempotent startup sample data loader (`scripts/load_sample_data.py`).
- Environment-configured analyst login (`/login`, `/logout`, `app/auth.py`) with PBKDF2-HMAC-SHA256 hashing, HMAC-SHA256 `HttpOnly` + `SameSite=Lax` session cookies, open-redirect sanitization, security headers, and login rate limiting.
- Detection accuracy evaluator (`scripts/evaluate_accuracy.py`) and generated report (`docs/accuracy_day4.md`).
- Day 4 tests (`tests/test_day4.py`) for Linux/Windows log parsers, detection rule boundaries, agent tool calls/allowlist, auth/security, sample loader, and accuracy table.
### Fixed
- Added missing `python-multipart>=0.0.9` to `requirements.txt` so HTML forms work inside clean Docker builds.
- Separated persistent SQLite storage (`/data`) from baked sample logs (`/app/data/raw`) to prevent Docker volume shadowing.

## [0.3.0] — Day 3 (2026-12-29)
### Added
- Alert Queue UI (`/`) with severity, status, and search filters.
- Detailed Case Page (`/cases/{id}`) with AI investigation summary, collapsible tool-call trace, chronological Event Timeline, raw log Evidence Viewer, and missing-evidence detection.
- Analyst triage workflow with atomic `cases.status` ↔ `alerts.status` synchronization, closing validation (requires verdict + reason), stale close-reason clearing on reopen, and deduplicated timestamped `case_comments`.
- Daily security reports in HTML (`/reports/daily`, `/reports/daily.html`), pure-Python multi-page PDF 1.4 (`/reports/daily.pdf`), and JSON (`/api/reports/daily`).
- Day 3 tests (`tests/test_day3.py`) including `pypdf` PDF parsing and XSS escaping checks.
### Fixed
- Resolved Jinja2 `dict.items` collision in `report_daily.html` (`report["items"]`).
- Changed HTML comment form `body` to `Form(default="")` so empty submissions show a friendly inline `400` banner instead of raw `422`.

## [0.2.0] — Day 2 (2026-12-28)
### Added
- Four strictly read-only investigation tools (`app/tools.py`): `search_logs`, `lookup_ip_reputation` (offline `data/ip_reputation.json`), `lookup_process_tree`, and `search_past_cases`.
- Local Ollama `qwen3.5:4b` agent (`app/agent.py`) with tool-call limits, timeouts, verified evidence IDs, `agent_runs` trace saving, deterministic fallback, and idempotent case creation.
- CLI runner (`scripts/run_day2.py`), read-only inspection APIs (`/api/agent-runs`, `/api/alerts/{id}/agent-runs`, `/api/cases`), and Day 2 tests (`tests/test_day2.py`).
### Fixed
- Added direct `event_ids` lookup, comma-separated `event_type`, and ranked multi-token `query` matching to `search_logs` so PowerShell evidence (`16512`, `16515`) is retrieved cleanly.
- Focused `lookup_ip_reputation` evidence on elevated/suspicious events instead of noisy benign DHCP logons.
- Tuned CPU-only Ollama defaults (`timeout=180s`, `keep_alive=10m`, `num_ctx=3072`, `num_predict=256`), compacted LLM tool outputs, switched summary turn to `include_tools=False`, and deduplicated fallback tool calls.

## [0.1.0] — Day 1 (2026-12-25)
### Added
- Core SQLite schema (`sources`, `events`, `alerts`, `cases`, `agent_runs`) and Pydantic data models.
- Deterministic synthetic log generator (`scripts/generate_logs.py`): exact 20,000 events (10K Linux + 10K Windows) with 4 planted incidents (brute force + success, Linux/Windows new admin user, suspicious PowerShell), preserved raw logs, and ground truth.
- Idempotent log ingestor (`app/ingest.py`), 3 Sigma-style YAML rules (`rules/*.yml`), detection engine (`app/detector.py`), basic FastAPI alert list (`app/main.py`), pipeline runner (`scripts/run_day1.py`), and Day 1 tests (`tests/test_day1.py`).
