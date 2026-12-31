"""CLI runner for Day 2: run local Qwen triage agent over alerts."""

from __future__ import annotations

import argparse
import json

from app.agent import AgentConfig, investigate_alert, investigate_all_alerts


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Day 2 SOC triage agent on alerts.")
    parser.add_argument("--alert-id", type=int, default=None, help="Investigate a single alert ID.")
    parser.add_argument("--force", action="store_true", help="Re-run even if alert already has an agent run.")
    parser.add_argument(
        "--fallback-only",
        action="store_true",
        help="Disable Ollama and run deterministic fallback investigation.",
    )
    parser.add_argument("--max-tool-calls", type=int, default=None, help="Override max tool calls per alert.")
    parser.add_argument("--timeout", type=float, default=None, help="Override per-alert timeout in seconds.")
    args = parser.parse_args()

    cfg = AgentConfig.from_env()
    if args.fallback_only:
        cfg.disable_ollama = True
    if args.max_tool_calls is not None:
        cfg.max_tool_calls = max(1, args.max_tool_calls)
    if args.timeout is not None:
        cfg.timeout_seconds = max(1.0, args.timeout)
        cfg.http_timeout_seconds = max(1.0, args.timeout)

    if args.alert_id is not None:
        results = [investigate_alert(args.alert_id, config=cfg)]
    else:
        results = investigate_all_alerts(config=cfg, skip_existing=not args.force)

    print(json.dumps({"runs": len(results), "results": results}, indent=2))


if __name__ == "__main__":
    main()
