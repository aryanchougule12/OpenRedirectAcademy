"""Runtime availability policy shared by the integration fixtures."""

from __future__ import annotations

import os

import pytest


def skip_or_fail_missing_runtime(reason: str) -> None:
    """Skip optional local checks, but never let CI silently omit a required runtime."""
    required = os.environ.get("CI", "").lower() == "true" or os.environ.get("ACADEMY_REQUIRE_RUNTIMES") == "1"
    if required:
        pytest.fail(f"Required runtime unavailable in CI: {reason}")
    pytest.skip(reason)
