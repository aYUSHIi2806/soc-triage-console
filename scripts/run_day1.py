"""Run the complete Day 1 pipeline: init DB -> generate 20K logs -> ingest -> detect."""

from __future__ import annotations

import json

from app.database import init_db
from app.detector import run_detection
from app.ingest import ingest_logs
from scripts.generate_logs import generate_all


def main() -> None:
    print("[1/4] Initializing SQLite database...")
    db_path = init_db()
    print(f"      DB ready: {db_path}")

    print("[2/4] Generating 20,000 synthetic events (10K Linux + 10K Windows)...")
    gen_stats = generate_all(seed=42)
    print(json.dumps(gen_stats, indent=2))

    print("[3/4] Ingesting raw logs into SQLite (raw files preserved)...")
    ingest_stats = ingest_logs()
    print(json.dumps(ingest_stats, indent=2))

    print("[4/4] Running Sigma-style detection rules...")
    detect_stats = run_detection()
    print(json.dumps(detect_stats, indent=2))

    print("\nDay 1 pipeline completed successfully!")
    print("Start the web UI with:")
    print("  python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload")


if __name__ == "__main__":
    main()
