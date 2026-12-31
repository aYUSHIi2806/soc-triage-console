"""Build a clean, secret-free versioned release ZIP for submission (Day 5)."""

from __future__ import annotations

import json
import re
import zipfile
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_ZIP_PATH = PROJECT_ROOT.parent / "soc-triage-console-v1.0.0.zip"

EXCLUDED_DIRS = {".venv", "venv", "__pycache__", ".pytest_cache", ".git", ".mypy_cache", ".ruff_cache"}
EXCLUDED_SUFFIXES = {".pyc", ".pyo", ".db", ".db-shm", ".db-wal", ".zip"}

SECRET_PATTERNS = [
    re.compile(r"sk-or-v1-[A-Za-z0-9]{16,}"),
    re.compile(r"nvapi-[A-Za-z0-9_-]{16,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
]

REQUIRED_ENTRIES = [
    "README.md",
    "CHANGELOG.md",
    "Dockerfile",
    "docker-compose.yml",
    ".env.example",
    "render.yaml",
    "requirements.txt",
    "app/main.py",
    "app/agent.py",
    "app/ai_config.py",
    "app/auth.py",
    "app/console.py",
    "app/database.py",
    "app/detector.py",
    "app/ingest.py",
    "app/reports.py",
    "app/tools.py",
    "data/raw/linux_auth.log",
    "data/raw/windows_events.jsonl",
    "data/ground_truth/incidents.json",
    "data/ip_reputation.json",
    "docs/accuracy_day4.md",
    "docs/demo_script.md",
    "docs/reviewer_summary.md",
]


def should_include(path: Path, root: Path) -> bool:
    rel = path.relative_to(root)
    for part in rel.parts:
        if part in EXCLUDED_DIRS:
            return False
    name = path.name
    if name == ".env" or (name.startswith(".env.") and name != ".env.example"):
        return False
    if name.endswith(tuple(EXCLUDED_SUFFIXES)) or name == ".DS_Store":
        return False
    return True


def build_release_zip(output_path: Path = DEFAULT_ZIP_PATH, root: Path = PROJECT_ROOT) -> dict[str, object]:
    files = sorted(p for p in root.rglob("*") if p.is_file() and should_include(p, root))
    output_path.parent.mkdir(parents=True, exist_ok=True)
    if output_path.exists():
        output_path.unlink()

    with zipfile.ZipFile(output_path, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for file_path in files:
            arcname = f"soc-triage-console/{file_path.relative_to(root).as_posix()}"
            zf.write(file_path, arcname=arcname)

    # Audit generated ZIP contents and scan for leaked secrets
    with zipfile.ZipFile(output_path, mode="r") as zf:
        names = zf.namelist()
        stripped = {n.removeprefix("soc-triage-console/") for n in names}

        for forbidden in (".env", "data/soc.db", "data/soc.db-shm", "data/soc.db-wal"):
            if forbidden in stripped:
                raise RuntimeError(f"SECURITY FAIL: forbidden file included in ZIP: {forbidden}")
        if any("/.venv/" in n or "/__pycache__/" in n for n in names):
            raise RuntimeError("BUILD FAIL: virtual env or cache directory leaked into ZIP.")

        missing = [req for req in REQUIRED_ENTRIES if req not in stripped]
        if missing:
            raise RuntimeError(f"BUILD FAIL: required files missing from ZIP: {missing}")

        secret_hits: list[str] = []
        for entry in names:
            if entry.endswith((".py", ".md", ".yml", ".yaml", ".html", ".json", ".txt", ".example")):
                text = zf.read(entry).decode("utf-8", errors="ignore")
                for pattern in SECRET_PATTERNS:
                    if pattern.search(text):
                        secret_hits.append(f"{entry}: matched {pattern.pattern}")
        if secret_hits:
            raise RuntimeError(f"SECURITY FAIL: potential secret found in ZIP: {secret_hits}")

    return {
        "zip_path": str(output_path),
        "file_count": len(files),
        "size_bytes": output_path.stat().st_size,
        "required_verified": len(REQUIRED_ENTRIES),
        "secret_scan_hits": 0,
    }


if __name__ == "__main__":
    print(json.dumps(build_release_zip(), indent=2))
