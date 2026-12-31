"""Pytest configuration for legacy Day 1-3 route tests.

Real production/Docker defaults enable analyst login (SOC_AUTH_ENABLED=true).
Legacy Day 1-3 tests ran before authentication existed, so this conftest sets
SOC_AUTH_ENABLED=false by default while tests/test_day4.py explicitly enables
and verifies SOC_AUTH_ENABLED=true end-to-end.
"""

from __future__ import annotations

import os

os.environ.setdefault("SOC_AUTH_ENABLED", "false")
