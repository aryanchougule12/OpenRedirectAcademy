"""Runtime-backed tests for the nginx 1.24 reverse-proxy redirect fixtures.

These tests launch a private, loopback-only nginx instance (and, for the proxy
header-trust case, the Python portal backend) and drive real HTTP requests
against it. The fixtures live in this module on purpose so the orchestrator can
lift them into tests/conftest.py verbatim at integration time.

Every assertion inspects the Location header of the FIRST response without
following redirects: vulnerable routes must redirect to an external host, secure
counterparts must stay on the nginx service origin.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import fields
from pathlib import Path
from urllib.parse import urlsplit

import httpx
import pytest

from runtime_support import skip_or_fail_missing_runtime

from redirect_academy.config import NGINX_PORT, PORTAL_PORT
from redirect_academy.manifest import Case
from redirect_academy.nginx_service.launcher import TEMPLATE_PATH, nginx_binary, render_config
from redirect_academy.nginx_service.proposed_cases import (
    PROPOSED_CASES,
    PROPOSED_CONTROL_PAIRS,
)

PROJECT = Path(__file__).resolve().parents[1]
NGINX_HOST = "127.0.0.1"
NGINX_ORIGIN = f"http://{NGINX_HOST}:{NGINX_PORT}"
NGINX_HEALTH_URL = f"{NGINX_ORIGIN}/health"
PORTAL_HEALTH_URL = f"http://127.0.0.1:{PORTAL_PORT}/health"
EXTERNAL_HOST = "evil.example"
EXTERNAL_TARGET = f"http://{EXTERNAL_HOST}/collect"


def _portal_ready() -> bool:
    try:
        return httpx.get(PORTAL_HEALTH_URL, timeout=0.35).status_code == 200
    except httpx.HTTPError:
        return False


@pytest.fixture(scope="session")
def portal_backend():
    """Ensure the Python portal (proxy upstream) is reachable on loopback."""
    if _portal_ready():
        yield
        return

    env = os.environ.copy()
    env.setdefault("PYTHONUNBUFFERED", "1")
    process = subprocess.Popen(
        [sys.executable, "-m", "redirect_academy", "serve"],
        cwd=PROJECT,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline and not _portal_ready():
        time.sleep(0.2)
    if not _portal_ready():
        process.terminate()
        skip_or_fail_missing_runtime("Could not start the Python portal backend on loopback for nginx proxy tests")
    yield
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()


@pytest.fixture(scope="session")
def nginx_service(portal_backend):
    """Render the config and run a private nginx instance on 127.0.0.1:8189."""
    binary = nginx_binary()
    if not Path(binary).exists() and shutil.which(binary) is None:
        skip_or_fail_missing_runtime(f"nginx binary not found ({binary}); install nginx 1.24 to run these tests")

    prefix = Path(tempfile.mkdtemp(prefix="academy-nginx-"))
    conf = render_config(
        prefix,
        port=NGINX_PORT,
        portal_host="127.0.0.1",
        portal_port=PORTAL_PORT,
    )
    process = subprocess.Popen(
        [binary, "-p", str(prefix), "-c", str(conf)],
        cwd=PROJECT,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    deadline = time.monotonic() + 10
    ready = False
    while time.monotonic() < deadline:
        if process.poll() is not None:
            pytest.fail("nginx fixture exited before becoming healthy")
        try:
            if httpx.get(NGINX_HEALTH_URL, timeout=0.35).status_code == 200:
                ready = True
                break
        except httpx.HTTPError:
            time.sleep(0.1)
    if not ready:
        process.terminate()
        pytest.fail(f"nginx fixture did not become healthy on {NGINX_HEALTH_URL}")

    try:
        yield NGINX_ORIGIN
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
        shutil.rmtree(prefix, ignore_errors=True)


def _location_host(location: str) -> str:
    return urlsplit(location).netloc


def test_proposed_cases_match_manifest_schema_and_config_routes():
    """Static check (no runtime): the proposed ground truth is self-consistent."""
    case_fields = {field.name for field in fields(Case)}
    by_id: dict[str, dict[str, object]] = {}
    for record in PROPOSED_CASES:
        assert set(record) == case_fields, record.get("case_id")
        assert record["origin"] == "nginx"
        assert str(record["case_id"]).startswith("nginx-")
        assert record["case_id"] not in by_id, "duplicate case_id"
        assert record["expected"] in {"vulnerable", "safe"}
        by_id[str(record["case_id"])] = record

    vulnerable_ids = {r["case_id"] for r in PROPOSED_CASES if r["expected"] == "vulnerable"}
    assert vulnerable_ids == set(PROPOSED_CONTROL_PAIRS), "every vuln case needs a control pair"
    for vuln_id, safe_id in PROPOSED_CONTROL_PAIRS.items():
        assert by_id[vuln_id]["expected"] == "vulnerable"
        assert by_id[safe_id]["expected"] == "safe"

    template = TEMPLATE_PATH.read_text(encoding="utf-8")
    for record in PROPOSED_CASES:
        assert str(record["path"]) in template, record["path"]


def test_health_endpoint_returns_ok(nginx_service):
    response = httpx.get(f"{nginx_service}/health", timeout=3)
    assert response.status_code == 200
    assert response.text.strip() == "ok"


def test_return_arg_open_redirect_and_map_control(nginx_service):
    # Vulnerable: return 302 $arg_url reflects the query value verbatim.
    # The query is placed inline so nginx receives the exact (unencoded) value.
    vulnerable = httpx.get(
        f"{nginx_service}/nginx/redirect/arg?url={EXTERNAL_TARGET}",
        follow_redirects=False,
        timeout=3,
    )
    assert vulnerable.status_code == 302
    assert vulnerable.headers["location"] == EXTERNAL_TARGET
    assert _location_host(vulnerable.headers["location"]) == EXTERNAL_HOST

    # Secure: an external URL collapses to the fixed /dashboard route.
    blocked = httpx.get(
        f"{nginx_service}/nginx/redirect/arg-safe?url={EXTERNAL_TARGET}",
        follow_redirects=False,
        timeout=3,
    )
    assert blocked.status_code == 302
    assert _location_host(blocked.headers["location"]) == f"{NGINX_HOST}:{NGINX_PORT}"
    assert EXTERNAL_HOST not in blocked.headers["location"]
    assert blocked.headers["location"].endswith("/dashboard")

    # Secure: a clean single-rooted same-origin path is still allowed through.
    allowed = httpx.get(
        f"{nginx_service}/nginx/redirect/arg-safe?url=/account",
        follow_redirects=False,
        timeout=3,
    )
    assert allowed.status_code == 302
    assert allowed.headers["location"] == f"{NGINX_ORIGIN}/account"


def test_rewrite_redirect_open_redirect_and_map_control(nginx_service):
    # Vulnerable: rewrite ^ $arg_dest redirect sends the client off-site.
    vulnerable = httpx.get(
        f"{nginx_service}/nginx/rewrite?dest={EXTERNAL_TARGET}",
        follow_redirects=False,
        timeout=3,
    )
    assert vulnerable.status_code == 302
    assert vulnerable.headers["location"] == EXTERNAL_TARGET
    assert _location_host(vulnerable.headers["location"]) == EXTERNAL_HOST

    # Secure: the rewrite target comes from the validated allowlist map.
    blocked = httpx.get(
        f"{nginx_service}/nginx/rewrite-safe?dest={EXTERNAL_TARGET}",
        follow_redirects=False,
        timeout=3,
    )
    assert blocked.status_code == 302
    assert EXTERNAL_HOST not in blocked.headers["location"]
    assert blocked.headers["location"].endswith("/dashboard")

    allowed = httpx.get(
        f"{nginx_service}/nginx/rewrite-safe?dest=/account",
        follow_redirects=False,
        timeout=3,
    )
    assert allowed.status_code == 302
    assert allowed.headers["location"] == f"{NGINX_ORIGIN}/account"


def test_proxy_forwarded_host_trust_and_fixed_host_control(nginx_service):
    # Vulnerable: the forwarded X-Forwarded-Host reaches the portal backend,
    # which builds an absolute Location from it.
    vulnerable = httpx.get(
        f"{nginx_service}/nginx/proxy/forwarded-host",
        headers={"X-Forwarded-Host": EXTERNAL_HOST},
        follow_redirects=False,
        timeout=3,
    )
    assert vulnerable.status_code == 302
    assert vulnerable.headers["location"] == f"http://{EXTERNAL_HOST}/collect"
    assert _location_host(vulnerable.headers["location"]) == EXTERNAL_HOST

    # Secure: the same header-dependent backend receives no X-Forwarded-Host.
    # It must reject the request rather than a fixed handler masking the proxy.
    blocked = httpx.get(
        f"{nginx_service}/nginx/proxy/forwarded-host-safe",
        headers={"X-Forwarded-Host": EXTERNAL_HOST},
        follow_redirects=False,
        timeout=3,
    )
    assert blocked.status_code == 400
    assert EXTERNAL_HOST not in blocked.headers.get("location", "")


def test_canonical_host_header_open_redirect_and_fixed_origin_control(nginx_service):
    # Vulnerable: Location is built from the client Host header ($host).
    vulnerable = httpx.get(
        f"{nginx_service}/nginx/canonical",
        headers={"Host": EXTERNAL_HOST},
        follow_redirects=False,
        timeout=3,
    )
    assert vulnerable.status_code == 302
    assert vulnerable.headers["location"] == f"http://{EXTERNAL_HOST}/nginx/canonical"
    assert _location_host(vulnerable.headers["location"]) == EXTERNAL_HOST

    # Secure: the authority is pinned to the fixed service origin regardless of
    # the client Host header.
    blocked = httpx.get(
        f"{nginx_service}/nginx/canonical-safe",
        headers={"Host": EXTERNAL_HOST},
        follow_redirects=False,
        timeout=3,
    )
    assert blocked.status_code == 302
    assert _location_host(blocked.headers["location"]) == f"localhost:{NGINX_PORT}"
    assert EXTERNAL_HOST not in blocked.headers["location"]
