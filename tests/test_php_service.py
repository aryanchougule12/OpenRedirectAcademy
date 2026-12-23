"""Live, runtime-backed integration tests for the PHP 8.3 redirect fixtures.

These tests start the real PHP built-in web server (``php -S``) as a subprocess
and exercise it over actual HTTP. Nothing here is mocked. If the ``php`` binary
is not on PATH the whole module is skipped.

The PHP fixtures model genuinely PHP-specific open-redirect behaviour:

* ``header("Location: $url")`` with unvalidated input;
* ``parse_url()`` host extraction that drops the port, so a host-only
  allowlist accepts the different-port local sink;
* ``FILTER_VALIDATE_URL`` misused as an allowlist (it only checks syntax);
* ``strpos()`` substring and trusted-prefix checks bypassed by crafted
  authorities (user-info confusion, ``evil/good`` query placement);
* a leading-slash guard that accepts a scheme-relative ``//host`` reference.

PHP's native ``header()`` rejects values containing CR/LF (since PHP 5.1.2), so
response-splitting via embedded newlines is blocked by the runtime; these
fixtures therefore focus on authority/host confusion, which ``header()`` does
not defend against.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import time
from pathlib import Path

import httpx
import pytest

from runtime_support import skip_or_fail_missing_runtime

from redirect_academy.config import ATTACKER_ORIGIN, PHP_ORIGIN, PHP_PORT

PROJECT = Path(__file__).resolve().parents[1]
ROUTER = PROJECT / "redirect_academy" / "php_service" / "router.php"
DOCROOT = ROUTER.parent
PHP_BIND = f"127.0.0.1:{PHP_PORT}"
PHP_BASE = f"http://{PHP_BIND}"
HEALTH_URL = f"{PHP_BASE}/health"

# A fully-qualified external destination on the controlled Academy sink.
SINK = f"{ATTACKER_ORIGIN}/collect?case=php-fixture"


@pytest.fixture(scope="session")
def php_service():
    """Start the real PHP built-in server for the fixtures, if not running."""
    try:
        response = httpx.get(HEALTH_URL, timeout=0.35)
        if response.status_code == 200 and response.json().get("status") == "ok":
            yield PHP_BASE
            return
    except httpx.HTTPError:
        pass

    php = shutil.which("php")
    if php is None:
        skip_or_fail_missing_runtime("PHP 8.3 is required for the PHP redirect exercises")

    env = os.environ.copy()
    env.update(
        {
            "PHP_BIND": "127.0.0.1",
            "PHP_PORT": str(PHP_PORT),
            "PHP_ORIGIN": PHP_ORIGIN,
            "ATTACKER_ORIGIN": ATTACKER_ORIGIN,
        }
    )
    process = subprocess.Popen(
        [php, "-S", PHP_BIND, "-t", str(DOCROOT), str(ROUTER)],
        cwd=str(PROJECT),
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    deadline = time.monotonic() + 10
    ready = False
    while time.monotonic() < deadline:
        if process.poll() is not None:
            pytest.fail("PHP fixture server exited before becoming healthy")
        try:
            response = httpx.get(HEALTH_URL, timeout=0.35)
            if response.status_code == 200 and response.json().get("status") == "ok":
                ready = True
                break
        except httpx.HTTPError:
            time.sleep(0.1)
    if not ready:
        process.terminate()
        pytest.fail(f"PHP fixture server did not become healthy on {PHP_BASE}")

    yield PHP_BASE
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()


def _get(base: str, path: str, url_value: str) -> httpx.Response:
    """GET a fixture route with ?url=<value>, never following redirects."""
    return httpx.get(
        f"{base}{path}", params={"url": url_value}, follow_redirects=False, timeout=3
    )


def test_php_health_runs_on_real_runtime(php_service):
    response = httpx.get(f"{php_service}/health", timeout=2)
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["service"] == "php-redirect-fixtures"
    assert body["php"].startswith("8.")


def test_php_header_location_emits_unvalidated_destination(php_service):
    # (a) header("Location: $url") with no validation.
    response = _get(php_service, "/php/header-location", SINK)
    assert response.status_code == 302
    assert response.headers["location"] == SINK


def test_php_parse_url_host_only_allowlist_drops_port(php_service):
    # (b) parse_url() host-only allowlist: the sink shares host "localhost".
    vulnerable = _get(php_service, "/php/parse-url-host", SINK)
    assert vulnerable.status_code == 302
    assert vulnerable.headers["location"] == SINK

    # A genuinely different host is rejected, so the guard is not vacuous.
    rejected = _get(php_service, "/php/parse-url-host", "http://evil.example/collect")
    assert rejected.status_code == 400


def test_php_filter_validate_url_is_not_an_allowlist(php_service):
    # (c) FILTER_VALIDATE_URL accepts the external sink because it is valid.
    vulnerable = _get(php_service, "/php/filter-validate", SINK)
    assert vulnerable.status_code == 302
    assert vulnerable.headers["location"] == SINK

    rejected = _get(php_service, "/php/filter-validate", "not-a-valid-url")
    assert rejected.status_code == 400


def test_php_strpos_substring_check_is_bypassable(php_service):
    # (d) strpos substring trust: trusted authority placed in an external URL.
    crafted = "http://localhost:8183/collect?r=localhost:8192"
    vulnerable = _get(php_service, "/php/substring", crafted)
    assert vulnerable.status_code == 302
    assert vulnerable.headers["location"] == crafted

    rejected = _get(php_service, "/php/substring", "http://localhost:8183/collect")
    assert rejected.status_code == 400


def test_php_prefix_check_is_bypassed_by_userinfo(php_service):
    # Trusted-prefix check bypassed by user-info confusion (good@evil).
    crafted = "http://localhost:8192@localhost:8183/collect?case=php-userinfo"
    vulnerable = _get(php_service, "/php/prefix-authority", crafted)
    assert vulnerable.status_code == 302
    assert vulnerable.headers["location"] == crafted

    rejected = _get(php_service, "/php/prefix-authority", SINK)
    assert rejected.status_code == 400


def test_php_leading_slash_guard_accepts_network_path(php_service):
    # Scheme-relative network-path reference accepted as a "local" path.
    network_path = "//localhost:8183/collect?case=php-network-path"
    vulnerable = _get(php_service, "/php/relative-prefix", network_path)
    assert vulnerable.status_code == 302
    assert vulnerable.headers["location"] == network_path

    rejected = _get(php_service, "/php/relative-prefix", "http://localhost:8183/collect")
    assert rejected.status_code == 400


def test_php_vulnerable_routes_are_confined_to_the_controlled_sink(php_service):
    # Each payload passes the route's intentionally weak validation rule but
    # must still be stopped by the lab-only sink rail.
    probes = (
        ("/php/header-location", "https://evil.example/collect"),
        ("/php/parse-url-host", "http://localhost:9999/collect"),
        ("/php/filter-validate", "https://evil.example/collect"),
        ("/php/substring", "https://evil.example/collect?r=localhost:8192"),
        ("/php/prefix-authority", f"{PHP_ORIGIN}@evil.example/collect"),
        ("/php/relative-prefix", "//evil.example/collect"),
    )
    for path, destination in probes:
        response = _get(php_service, path, destination)
        assert response.status_code == 400, (path, destination, response.text)


def test_php_same_origin_control_requires_exact_scheme_host_port(php_service):
    # Secure: exact scheme+host+port and no user-info.
    rejected_sink = _get(php_service, "/php/same-origin-safe", SINK)
    assert rejected_sink.status_code == 400

    rejected_userinfo = _get(
        php_service, "/php/same-origin-safe", f"http://user@localhost:{PHP_PORT}/dashboard"
    )
    assert rejected_userinfo.status_code == 400

    accepted = _get(php_service, "/php/same-origin-safe", f"{PHP_ORIGIN}/dashboard")
    assert accepted.status_code == 302
    assert accepted.headers["location"] == f"{PHP_ORIGIN}/dashboard"


def test_php_filter_allowlist_control_combines_validation_and_allowlist(php_service):
    # Secure: FILTER_VALIDATE_URL then an exact scheme/host/port allowlist.
    rejected = _get(php_service, "/php/filter-allowlist-safe", SINK)
    assert rejected.status_code == 400

    accepted = _get(php_service, "/php/filter-allowlist-safe", f"{PHP_ORIGIN}/dashboard")
    assert accepted.status_code == 302
    assert accepted.headers["location"] == f"{PHP_ORIGIN}/dashboard"


def test_php_relative_control_rejects_network_path_and_backslash(php_service):
    # Secure: single-rooted relative path only.
    for bad in (
        "//localhost:8183/collect",
        "/\\localhost:8183/collect",
        "http://localhost:8183/collect",
    ):
        rejected = _get(php_service, "/php/relative-safe", bad)
        assert rejected.status_code == 400, bad

    accepted = _get(php_service, "/php/relative-safe", "/dashboard")
    assert accepted.status_code == 302
    assert accepted.headers["location"] == f"{PHP_ORIGIN}/dashboard"
