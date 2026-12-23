"""Runtime-backed integration tests for the Apache httpd 2.4 redirect fixture.

These tests start a dedicated loopback ``apache2`` instance (ServerRoot in a
tempdir, generated ``httpd.conf``) on 127.0.0.1:8190 and, for the proxy cases,
the real Python portal backend on 127.0.0.1:8181/8183. Every assertion inspects
the ``Location`` header of the FIRST response with redirects disabled. Nothing is
mocked; if ``apache2`` is not installed the module is skipped.
"""

from __future__ import annotations

import grp
import os
import pwd
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx
import pytest

from runtime_support import skip_or_fail_missing_runtime

from redirect_academy.apache_service import (
    find_modules_dir,
    pick_mpm_module,
    render_config,
)
from redirect_academy.config import APACHE_ORIGIN, APACHE_PORT

PROJECT = Path(__file__).resolve().parents[1]

BIND = "127.0.0.1"
APACHE_BASE = f"http://{BIND}:{APACHE_PORT}"
APACHE_HEALTH_URL = f"{APACHE_BASE}/health"

PORTAL_HEALTH_URL = "http://127.0.0.1:8181/health"
ATTACKER_HEALTH_URL = "http://127.0.0.1:8183/health"
PORTAL_BACKEND = "http://127.0.0.1:8181"

# The local sink the deliberately vulnerable routes are allowed to reach.
SINK = "http://localhost:8183/collect"


def _apache_binary() -> str | None:
    for candidate in ("/usr/sbin/apache2", "/usr/sbin/httpd"):
        if Path(candidate).exists():
            return candidate
    return shutil.which("apache2") or shutil.which("httpd")


def _run_identity() -> tuple[str | None, str | None]:
    """Pick a (user, group) the dropped-privilege Apache can run as.

    When pytest runs as root, Apache refuses to serve as root, so it must drop
    to an unprivileged account (``www-data`` when present). When pytest runs as
    a normal user the ``User``/``Group`` directives are omitted and Apache keeps
    the current identity.
    """
    if os.geteuid() != 0:
        return (None, None)
    for user in ("www-data", "apache", "daemon", "nobody"):
        try:
            entry = pwd.getpwnam(user)
        except KeyError:
            continue
        group = grp.getgrgid(entry.pw_gid).gr_name
        return (user, group)
    return (None, None)


def _wait_health(url: str, deadline: float, process: subprocess.Popen | None = None) -> bool:
    while time.monotonic() < deadline:
        if process is not None and process.poll() is not None:
            return False
        try:
            if httpx.get(url, timeout=0.5).status_code == 200:
                return True
        except httpx.HTTPError:
            time.sleep(0.15)
    return False


@pytest.fixture(scope="session")
def portal_backend():
    """Start the real Academy portal + attacker services for the proxy cases."""

    def ready() -> bool:
        try:
            return (
                httpx.get(PORTAL_HEALTH_URL, timeout=0.5).status_code == 200
                and httpx.get(ATTACKER_HEALTH_URL, timeout=0.5).status_code == 200
            )
        except httpx.HTTPError:
            return False

    process = None
    if not ready():
        env = os.environ.copy()
        env.setdefault("PYTHONUNBUFFERED", "1")
        process = subprocess.Popen(
            [sys.executable, "-m", "redirect_academy", "serve"],
            cwd=PROJECT,
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline and not ready():
            if process.poll() is not None:
                pytest.fail("Academy portal backend exited before becoming healthy")
            time.sleep(0.2)
        if not ready():
            process.terminate()
            skip_or_fail_missing_runtime("Could not start the Academy portal backend on ports 8181/8183")
    yield
    if process is not None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()


@pytest.fixture(scope="session")
def apache_server(portal_backend):
    """Render a config and run a dedicated apache2 instance on 127.0.0.1:8190."""
    binary = _apache_binary()
    if binary is None:
        skip_or_fail_missing_runtime("Apache httpd 2.4 (apache2/httpd) is required for Apache redirect exercises")

    modules_dir = find_modules_dir()
    if modules_dir is None:
        skip_or_fail_missing_runtime("Could not locate the Apache loadable modules directory")
    mpm = pick_mpm_module(modules_dir)
    if mpm is None:
        skip_or_fail_missing_runtime("No Apache MPM module (event/worker/prefork) is available")

    # A tempdir directly under the system temp root keeps every ancestor
    # world-traversable, which matters when Apache drops to an unprivileged user.
    server_root = Path(tempfile.mkdtemp(prefix="academy-apache-"))
    logs_dir = server_root / "logs"
    logs_dir.mkdir()
    (server_root / "health.json").write_text('{"service": "apache-redirect-fixture", "status": "ok"}\n')

    run_user, run_group = _run_identity()
    conf_text = render_config(
        server_root=str(server_root),
        pid_file=str(server_root / "httpd.pid"),
        error_log=str(logs_dir / "error.log"),
        bind=BIND,
        port=APACHE_PORT,
        apache_origin=APACHE_ORIGIN,
        portal_backend=PORTAL_BACKEND,
        modules_dir=modules_dir,
        mpm_module=mpm,
        run_user=run_user,
        run_group=run_group,
    )
    conf_path = server_root / "httpd.conf"
    conf_path.write_text(conf_text)

    # When Apache drops privileges (root -> www-data) it must be able to
    # traverse and write under the ServerRoot.
    if run_user is not None:
        for path in (server_root, logs_dir):
            os.chmod(path, 0o777)
        for child in server_root.iterdir():
            os.chmod(child, 0o666 if child.is_file() else 0o777)

    # Fail fast on a bad config instead of a mysterious startup hang.
    syntax = subprocess.run(
        [binary, "-d", str(server_root), "-f", str(conf_path), "-t"],
        capture_output=True,
        text=True,
    )
    if syntax.returncode != 0:
        pytest.fail(f"Generated Apache config failed validation:\n{syntax.stderr}")

    process = subprocess.Popen(
        [binary, "-d", str(server_root), "-f", str(conf_path), "-DFOREGROUND"],
        cwd=str(server_root),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    if not _wait_health(APACHE_HEALTH_URL, time.monotonic() + 15, process):
        process.terminate()
        error_log = logs_dir / "error.log"
        detail = error_log.read_text()[-2000:] if error_log.exists() else "(no error log)"
        pytest.fail(f"Apache fixture did not become healthy on {APACHE_BASE}\n{detail}")

    yield APACHE_BASE
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
    shutil.rmtree(server_root, ignore_errors=True)


def _location(base: str, path: str, **kwargs) -> httpx.Response:
    return httpx.get(f"{base}{path}", follow_redirects=False, timeout=3, **kwargs)


# --- (a) mod_rewrite [R] query reflection -----------------------------------


def test_rewrite_query_reflect_is_open(apache_server):
    response = _location(apache_server, "/go?u=http://localhost:8183/collect")
    assert response.status_code == 302
    assert response.headers["location"] == SINK


def test_rewrite_query_allowlist_falls_back_to_fixed(apache_server):
    external = _location(apache_server, "/go-safe?u=http://localhost:8183/collect")
    assert external.status_code == 302
    assert external.headers["location"] == f"{APACHE_ORIGIN}/dashboard"

    same_origin = _location(apache_server, f"/go-safe?u={APACHE_ORIGIN}/account")
    assert same_origin.status_code == 302
    assert same_origin.headers["location"] == f"{APACHE_ORIGIN}/account"


# --- (b) mod_alias RedirectMatch reflection ---------------------------------


def test_redirectmatch_reflect_is_open(apache_server):
    response = _location(apache_server, "/alias/http://localhost:8183/collect")
    assert response.status_code == 302
    assert response.headers["location"] == SINK


def test_redirectmatch_fixed_ignores_input(apache_server):
    response = _location(apache_server, "/alias-safe/http://localhost:8183/collect")
    assert response.status_code == 302
    assert response.headers["location"] == f"{APACHE_ORIGIN}/dashboard"


# --- (c) mod_proxy Host / X-Forwarded-Host trust ----------------------------


def test_proxy_preserve_host_reflects_client_host(apache_server):
    response = _location(apache_server, "/proxy/host", headers={"Host": "localhost:8183"})
    assert response.status_code == 302
    assert response.headers["location"] == SINK


def test_proxy_fixed_host_does_not_reflect_client_host(apache_server):
    response = _location(apache_server, "/proxy/host-safe", headers={"Host": "localhost:8183"})
    assert response.status_code == 302
    location = response.headers["location"]
    assert location.startswith("http://127.0.0.1:8181/")
    assert "8183" not in location


def test_proxy_forwarded_host_trust_is_open(apache_server):
    response = _location(apache_server, "/proxy/header", headers={"Host": "localhost:8183"})
    assert response.status_code == 302
    assert response.headers["location"] == SINK


def test_proxy_pinned_forwarded_host_is_fixed(apache_server):
    response = _location(apache_server, "/proxy/header-safe", headers={"Host": "localhost:8183"})
    assert response.status_code == 302
    location = response.headers["location"]
    assert location == f"{APACHE_ORIGIN}/collect"
    assert "8183" not in location


# --- (d) AllowEncodedSlashes normalization quirk ----------------------------


def test_encoded_slash_passthrough_is_open(apache_server):
    response = _location(apache_server, "/enc/http:%2f%2flocalhost:8183%2fcollect")
    assert response.status_code == 302
    assert response.headers["location"] == SINK


def test_encoded_and_literal_absolute_urls_rejected_by_safe_path(apache_server):
    encoded = _location(apache_server, "/enc-safe/http:%2f%2flocalhost:8183%2fcollect")
    assert encoded.status_code == 400

    # Literal slashes bypass the encoded-separator rewrite guard, so the safe
    # route must also terminate at the validated path backend.
    literal = _location(apache_server, "/enc-safe/http://localhost:8183/collect")
    assert literal.status_code == 400
    assert "Location" not in literal.headers


# --- fixture self-check -----------------------------------------------------


def test_health_endpoint(apache_server):
    response = httpx.get(APACHE_HEALTH_URL, timeout=3)
    assert response.status_code == 200
    assert "ok" in response.text
