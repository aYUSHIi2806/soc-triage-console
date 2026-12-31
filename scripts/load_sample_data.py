"""Idempotent sample data loader for local and Docker startup (Day 4)."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from app.agent import AgentConfig, investigate_all_alerts
from app.database import PROJECT_ROOT, get_db_path, init_db
from app.detector import run_detection
from app.ingest import ingest_logs
from scripts.generate_logs import generate_all

RAW_DIR = PROJECT_ROOT / "data" / "raw"
LINUX_RAW = RAW_DIR / "linux_auth.log"
WINDOWS_RAW = RAW_DIR / "windows_events.jsonl"


def load_sample_data(
    db_path: Path | None = None,
    force_load: bool | None = None,
    run_initial_triage: bool | None = None,
) -> dict[str, Any]:
    """Initialize SQLite and load the 20K synthetic sample dataset idempotently."""
    target_db = db_path or get_db_path()
    init_db(target_db)

    should_load = (
        force_load
        if force_load is not None
        else os.environ.get("SOC_LOAD_SAMPLE_DATA", "true").strip().lower() not in ("0", "false", "no")
    )
    if not should_load:
        return {"skipped": True, "reason": "SOC_LOAD_SAMPLE_DATA=false", "db_path": str(target_db)}

    generated = None
    if not LINUX_RAW.exists() or not WINDOWS_RAW.exists():
        generated = generate_all(seed=42)

    ingest_stats = ingest_logs(linux_path=LINUX_RAW, windows_path=WINDOWS_RAW, db_path=target_db)
    detect_stats = run_detection(db_path=target_db)

    should_triage = (
        run_initial_triage
        if run_initial_triage is not None
        else os.environ.get("SOC_RUN_INITIAL_TRIAGE", "false").strip().lower() in ("1", "true", "yes")
    )
    triage_runs = 0
    if should_triage:
        cfg = AgentConfig.from_env()
        cfg.disable_ollama = True  # Keep container startup fast and deterministic
        triage_results = investigate_all_alerts(config=cfg, db_path=target_db, skip_existing=True)
        triage_runs = len(triage_results)

    return {
        "skipped": False,
        "db_path": str(target_db),
        "generated": generated is not None,
        "ingest": ingest_stats,
        "detection": detect_stats,
        "fallback_triage_runs_created": triage_runs,
    }


def main() -> None:
    print(json.dumps(load_sample_data(), indent=2))


if __name__ == "__main__":
    main()
