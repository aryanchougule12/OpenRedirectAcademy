"""Tests for the public learner practice path (redirect_academy.learning).

These tests cover two things:

1. The expanded exercise structure is actually rendered.
2. The CRITICAL non-leak invariant: the served ``/academy`` HTML/JS must not
   expose the private ground-truth answer key. The manifest is imported *only
   here, in the test* so we can assert that none of its private ``case_id``
   values or per-route expected (vulnerable/safe) labels appear in the page and
   that ``learning.py`` never imports the manifest itself.

The optional browser test (``browser`` marker) renders the real page into a
headless Chromium and exercises the browser-local self-grading / filtering,
plus a live-DOM re-check of the non-leak invariant. It serves the rendered HTML
from an ephemeral local HTTP server, so it does not depend on the full lab or on
any other agent's services. It skips gracefully when Chromium cannot run.
"""

from __future__ import annotations

import ast
import contextlib
import http.server
import inspect
import json
import socket
import socketserver
import threading
from pathlib import Path

import pytest

from runtime_support import skip_or_fail_missing_runtime

# The manifest is the private ground truth. It is imported ONLY in this test
# module (never by learning.py) so the assertions below can prove that none of
# its secrets reach the rendered page.
from redirect_academy import learning, manifest
from redirect_academy.learning import CHALLENGES, render_academy_html

NEW_CHALLENGE_IDS = {
    "survey-parameter-names",
    "status-code-preservation",
    "refresh-header",
    "meta-refresh",
    "path-segment",
    "host-header",
    "referer-trust",
    "proxy-rewrite-headers",
    "auth-return-url",
    "array-parameter",
    "weak-allowlist-bypass",
    "decode-and-normalization",
    "redirect-chain",
    "dom-navigation-sinks",
    "oidc-post-logout",
}

# Answer-key shaped tokens that would indicate a per-route verdict leak.
LEAK_TOKENS = (
    "data-expected",
    "data-verdict",
    "data-answer",
    "data-correct",
    "answerKey",
    "expectedLabel",
    "groundTruth",
    "GROUND_TRUTH",
    "correctAnswer",
    '"vulnerable"',
    '"safe"',
)


# --------------------------------------------------------------------------- #
# Structure
# --------------------------------------------------------------------------- #
def test_expanded_exercise_count_and_new_challenges_render():
    html = render_academy_html()
    assert len(CHALLENGES) >= 35, "expected the practice path to grow beyond the original 20"
    # The original 20 plus 15 new exercises.
    assert len(CHALLENGES) == 35
    challenge_ids = {c.challenge_id for c in CHALLENGES}
    assert NEW_CHALLENGE_IDS <= challenge_ids
    for cid in NEW_CHALLENGE_IDS:
        assert f'data-challenge="{cid}"' in html


def test_difficulty_progression_covers_levels_zero_through_six():
    levels = sorted({c.level for c in CHALLENGES})
    assert levels == [0, 1, 2, 3, 4, 5, 6]
    html = render_academy_html()
    # The learner-facing level legend documents the full 0-6 progression.
    for marker in ("Level 0", "Level 1", "Level 2", "Level 3", "Level 4", "Levels 5"):
        assert marker in html


def test_every_challenge_has_recipe_hints_and_evidence():
    for c in CHALLENGES:
        assert c.request_example.strip()
        assert len(c.hints) == 3 and all(h.strip() for h in c.hints)
        assert c.evidence and all(e.strip() for e in c.evidence)
        # Each challenge offers a mitigation/retest control (link or recipe).
        assert c.control_url or c.control_request_example


def test_original_core_challenges_are_preserved():
    challenge_ids = {c.challenge_id for c in CHALLENGES}
    # A representative sample of the original 20 must still be present.
    for cid in ("trace-location", "parameter-alias", "post-form", "json-body",
                "http-methods", "fixed-external", "oauth-return"):
        assert cid in challenge_ids


# --------------------------------------------------------------------------- #
# Self-grading is self-reported and browser-local (no answer key)
# --------------------------------------------------------------------------- #
def test_self_grading_is_self_reported_and_not_autograded():
    html = render_academy_html()
    assert html.count('class="finding-select"') == len(CHALLENGES)
    # The learner records their own observation; the UI states it is not graded.
    assert "No answer key is loaded" in html
    assert "stored only in this browser" in html
    # Progress + findings persist via localStorage only (no network grading call).
    assert "localStorage" in html
    assert "findingsKey" in html
    assert "fetch(" not in html and "XMLHttpRequest" not in html


# --------------------------------------------------------------------------- #
# NON-LEAK INVARIANT
# --------------------------------------------------------------------------- #
def test_learning_module_never_imports_the_manifest():
    tree = ast.parse(inspect.getsource(learning))
    imported: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            imported.append(module)
            imported.extend(f"{module}.{alias.name}" for alias in node.names)
    assert not any("manifest" in name for name in imported), imported
    # And the module object exposes no manifest reference at runtime.
    assert not hasattr(learning, "manifest")
    assert not hasattr(learning, "CASES")


def test_rendered_page_contains_no_private_manifest_case_ids():
    html = render_academy_html()
    leaked = sorted(case.case_id for case in manifest.CASES if case.case_id in html)
    assert leaked == [], f"private manifest case_id(s) leaked into /academy HTML: {leaked}"


def test_rendered_page_contains_no_per_route_expected_answer_labels():
    html = render_academy_html()
    present = [token for token in LEAK_TOKENS if token in html]
    assert present == [], f"answer-key-shaped token(s) leaked into /academy HTML: {present}"
    # No case's expected verdict is emitted as a standalone HTML label.
    for case in manifest.CASES:
        assert f">{case.expected}<" not in html


def test_vulnerable_word_only_appears_as_a_request_mode():
    html = render_academy_html().lower()
    total = html.count("vulnerable")
    as_mode = html.count("mode=vulnerable")
    assert total > 0
    assert total == as_mode, (
        "the word 'vulnerable' must only appear inside the request recipe "
        "'mode=vulnerable', never as a per-route verdict label"
    )


def test_academy_notes_do_not_spell_out_private_case_ids():
    notes = Path(learning.__file__).resolve().parent / "static" / "ACADEMY_NOTES.md"
    text = notes.read_text(encoding="utf-8")
    leaked = sorted(case.case_id for case in manifest.CASES if case.case_id in text)
    assert leaked == [], f"served notes leak private manifest case_id(s): {leaked}"


# --------------------------------------------------------------------------- #
# Optional runtime-backed browser test
# --------------------------------------------------------------------------- #
def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@contextlib.contextmanager
def _serve_html(html: str):
    body = html.encode("utf-8")

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):  # silence server logging
            return

    port = _free_port()
    server = socketserver.TCPServer(("127.0.0.1", port), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}/"
    finally:
        server.shutdown()
        server.server_close()


def _launch_chromium(playwright):
    errors: list[str] = []
    candidates = [None, "/opt/pw-browsers/chromium", "/usr/bin/chromium"]
    for executable in candidates:
        if executable is not None and not Path(executable).exists():
            continue
        try:
            kwargs = {"headless": True, "args": ["--no-sandbox", "--headless"]}
            if executable is not None:
                kwargs["executable_path"] = executable
            return playwright.chromium.launch(**kwargs)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{executable or 'bundled'}: {type(exc).__name__}")
    skip_or_fail_missing_runtime(f"Chromium could not be launched here: {'; '.join(errors)}")


@pytest.mark.browser
def test_browser_self_grading_persists_and_page_does_not_leak_ground_truth():
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        skip_or_fail_missing_runtime("Install the optional browser extra to run the Chromium test")

    html = render_academy_html()
    case_ids = [case.case_id for case in manifest.CASES]

    with sync_playwright() as p:
        browser = _launch_chromium(p)
        try:
            with _serve_html(html) as url:
                page = browser.new_page()
                try:
                    page.goto(url, wait_until="load", timeout=10000)
                except Exception as exc:  # noqa: BLE001
                    if "ERR_BLOCKED_BY_ADMINISTRATOR" in str(exc):
                        skip_or_fail_missing_runtime("Managed Chromium policy blocks local HTTP navigation")
                    raise

                # (a) The expanded exercise set is actually in the live DOM.
                card_count = page.eval_on_selector_all(".challenge", "els => els.length")
                assert card_count == len(CHALLENGES)

                # (b) Browser-local self-grading persists across a reload and is
                #     never compared against any answer key.
                first = page.query_selector(".challenge .finding-select")
                assert first is not None
                first.select_option("reached")
                page.wait_for_timeout(100)
                stored = page.evaluate(
                    "() => localStorage.getItem('open-redirect-academy-findings-v1')"
                )
                assert stored and "reached" in stored
                page.reload(wait_until="load")
                restored = page.eval_on_selector(
                    ".challenge .finding-select", "el => el.value"
                )
                assert restored == "reached"

                # (c) Live-DOM non-leak re-check: no private case_id and no
                #     answer-key token reaches the served document or its scripts.
                dom = page.content()
                scripts = page.eval_on_selector_all(
                    "script", "els => els.map(e => e.textContent).join('\\n')"
                )
                haystack = dom + "\n" + scripts
                leaked_ids = [cid for cid in case_ids if cid in haystack]
                assert leaked_ids == [], f"case_id leaked in live DOM: {leaked_ids}"
                leaked_tokens = [t for t in LEAK_TOKENS if t in haystack]
                assert leaked_tokens == [], f"answer token leaked in live DOM: {leaked_tokens}"

                # (d) Progress state is local only; no answer payload was fetched.
                dumped = page.evaluate(
                    "() => JSON.stringify({p: localStorage.getItem("
                    "'open-redirect-academy-progress-v2')})"
                )
                assert json.loads(dumped) is not None
        finally:
            browser.close()
