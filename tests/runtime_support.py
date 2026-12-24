"""Runtime availability policy shared by the integration fixtures."""

from __future__ import annotations

import os
import shutil
from pathlib import Path

import pytest


def skip_or_fail_missing_runtime(reason: str) -> None:
    """Skip optional local checks, but never let CI silently omit a required runtime."""
    required = os.environ.get("CI", "").lower() == "true" or os.environ.get("ACADEMY_REQUIRE_RUNTIMES") == "1"
    if required:
        pytest.fail(f"Required runtime unavailable in CI: {reason}")
    pytest.skip(reason)


def launch_chromium(playwright, *, args: list[str] | None = None):
    """Launch an installed Playwright/system Chromium, skipping only if absent."""
    candidates = [playwright.chromium.executable_path]
    candidates.extend(
        path
        for name in ("chromium", "chromium-browser")
        if (path := shutil.which(name)) is not None
    )
    executables = list(dict.fromkeys(path for path in candidates if Path(path).is_file()))
    if not executables:
        skip_or_fail_missing_runtime(
            "Chromium executable not found; install it with `playwright install chromium` "
            "or set PLAYWRIGHT_BROWSERS_PATH to the installed browser cache"
        )

    errors = []
    for executable in executables:
        try:
            return playwright.chromium.launch(
                headless=True,
                args=["--no-sandbox", *(args or [])],
                executable_path=executable,
            )
        except Exception as exc:
            errors.append(f"{executable}: {type(exc).__name__}: {exc}")
    pytest.fail("Chromium executable was found but could not launch: " + "; ".join(errors))

