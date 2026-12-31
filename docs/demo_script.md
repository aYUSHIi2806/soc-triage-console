# Demo Video Script — Small Office Agentic SOC Triage Console (`v1.0.0`)

- **Target Duration:** 6–7 minutes (fits 2–8 min & 5–8 min requirements)
- **Format:** Screen recording of VS Code PowerShell + Browser (`http://127.0.0.1:8000`)
- **Tone:** Clear, beginner-friendly walkthrough

---

## Scene 1 — Introduction & Problem (0:00 – 0:45)
- **Show:** `README.md` architecture diagram (or VS Code file tree).
- **Narration:**
  > "Hello! This is my **Small Office Agentic SOC Triage Console (`v1.0.0`)** — an installable, strictly read-only security triage console designed for small offices. It ingests 20,000 synthetic Linux and Windows logs into SQLite, detects suspicious incidents with Sigma-style YAML rules, investigates alerts using a local Ollama `qwen3.5:4b` model — or a reviewer's own OpenRouter / NVIDIA NIM key — and gives analysts case pages, timelines, raw evidence, verdicts, comments, and daily HTML/PDF reports. All actions are strictly read-only with zero automatic blocking or killing."

---

## Scene 2 — Synthetic 20K Logs, Ingestion & Detection (0:45 – 1:45)
- **Show:** VS Code PowerShell terminal.
- **Run:**
  ```powershell
  python -m scripts.run_day1
  python -m scripts.evaluate_accuracy
  ```
- **Highlight on screen:**
  - `10,000` Linux + `10,000` Windows = **`20,000` events**
  - Raw files preserved untouched in `data/raw/` and ground truth in `data/ground_truth/incidents.json`
  - Rerunning produces `newly_inserted: 0` (idempotent!)
  - Accuracy table: **`soc-rule-001` (brute force + success), `soc-rule-002` (new admin user — Linux & Windows), `soc-rule-003` (suspicious PowerShell)** -> **TP=4, FP=0, FN=0** (and honestly mention the clean synthetic dataset caveat!).

---

## Scene 3 — Local Qwen Agent, Read-Only Tools & Fallback (1:45 – 3:00)
- **Show:** `app/tools.py` briefly, then run fast fallback check (or show saved real `qwen3.5:4b` Run #8 in `/cases/4`):
  ```powershell
  python -m scripts.run_day2 --fallback-only --alert-id 1 --force
  ```
- **Narration:**
  > "Here are the 4 strictly read-only investigation tools: `search_logs` (with direct `event_ids` lookup and multi-token ranked search), `lookup_ip_reputation` (offline local threat feed), `lookup_process_tree`, and `search_past_cases`. The local `qwen3.5:4b` model runs with hard tool-call limits (`max_tool_calls=6`) and timeouts (`180s`). If the model is offline or times out, our deduplicated deterministic fallback runs automatically and still saves the full tool trace, verified evidence IDs, and creates the case."

---

## Scene 4 — Login, Security & Alert Queue (3:00 – 4:00)
- **Show:** Browser at `http://127.0.0.1:8000` (with `SOC_AUTH_ENABLED=true`).
- **Actions:**
  1. Show automatic redirect to `/login`.
  2. Enter a wrong password → show friendly `401` error.
  3. Sign in with `.env` analyst credentials (never reveal password on screen!).
  4. On **Alert Queue (`/`)**: filter by `Severity=High`, search `HR-WS-02`, then click **Reset**.
- **Narration:**
  > "Credentials and session secrets live only in `.env`, with PBKDF2 hashing, HMAC-signed `HttpOnly` `SameSite=Lax` cookies, security headers, and login rate limiting."

---

## Scene 5 — Case Page, AI Trace, Timeline, Raw Evidence, Verdicts & Comments (4:00 – 5:30)
- **Show:** Click **Open Case** on Alert #4 (`/cases/4` — Suspicious PowerShell).
- **Actions:**
  1. Highlight the real `completed` `qwen3.5:4b` summary identifying `HR-WS-02`, `corp\a.verma`, encoded PowerShell, and `stage.ps1` download from `198.51.100.77`.
  2. Expand **View AI Tool-Call Trace** showing `search_logs`, `lookup_ip_reputation`, `lookup_process_tree`, `search_past_cases`.
  3. Scroll through chronological **Event Timeline** and untouched **Evidence Viewer** (`#16512`, `#16515`).
  4. Try closing with blank verdict/reason → show inline validation error (`400`).
  5. Select `Investigating` or `Closed` + `True Positive` + closing reason → save → show synced alert status on Alert Queue.
  6. Post a comment, then post the **exact same comment** again → show yellow duplicate-comment protection banner!

---

## Scene 6 — AI Setup (BYOK OpenRouter / NVIDIA NIM) & Daily HTML/PDF Reports (5:30 – 6:20)
- **Show:**
  1. Open `/ai-setup` → explain keeping local Ollama by default while reviewers on a hosted link can enter their own **OpenRouter** or **NVIDIA NIM** API key (stored in memory only, never persisted or echoed back).
  2. Open `/reports/daily` → click **Download HTML** and **Download PDF** → open the downloaded 2-page PDF.

---

## Scene 7 — Docker Compose, Automated Tests & Wrap-Up (6:20 – 7:00)
- **Show:** VS Code terminal:
  ```powershell
  docker compose --env-file .env.example config
  python -m pytest -v
  ```
- **Closing Narration:**
  > "Everything is packaged with `Dockerfile`, `docker-compose.yml` (local-only `127.0.0.1:8000` binding, persistent `/data` SQLite volume, host Ollama bridge), `render.yaml` for public HTTPS hosting, a complete `README.md`, `CHANGELOG.md`, and a clean secret-free release ZIP (`soc-triage-console-v1.0.0.zip`). Thanks for watching!"
