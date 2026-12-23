"""Runtime-backed integration tests for the Go net/http redirect fixture.

The fixture compiles the standalone Go service (standard library only, so
``go build`` needs no network access) into a temporary directory and runs the
binary on 127.0.0.1:8191, mirroring the compile-then-run pattern used by the
Java sidecar. Tests are skipped when the Go toolchain is not installed.

Every assertion inspects the ``Location`` header of the *first* response with
redirect following disabled, proving the real Go server produced the behaviour.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

import httpx
import pytest

from runtime_support import skip_or_fail_missing_runtime

PROJECT = Path(__file__).resolve().parents[1]
GO_SERVICE_DIR = PROJECT / "redirect_academy" / "go_service"
GO_BIND = "127.0.0.1"
GO_PORT = "8191"
GO_ORIGIN = "http://localhost:8191"
SINK_ORIGIN = "http://localhost:8183"
GO_HEALTH_URL = f"{GO_ORIGIN}/health"


@pytest.fixture(scope="session")
def go_service():
    """Compile and start the runtime-backed Go redirect fixture."""
    try:
        response = httpx.get(GO_HEALTH_URL, timeout=0.35)
        if response.status_code == 200 and response.json().get("status") == "ok":
            yield GO_ORIGIN
            return
    except httpx.HTTPError:
        pass

    go = shutil.which("go")
    if go is None:
        skip_or_fail_missing_runtime("Go 1.27 or newer is required for the Go URL parser exercises")

    env = os.environ.copy()
    # Standard-library-only module: build fully offline and never fetch a
    # different toolchain, so the fixture works in air-gapped CI.
    env.update({"GOPROXY": "off", "GOFLAGS": "-mod=mod", "GOTOOLCHAIN": "local"})

    with tempfile.TemporaryDirectory(prefix="academy-go-") as build_dir:
        binary = Path(build_dir) / "goservice"
        build = subprocess.run(
            [go, "build", "-o", str(binary), "."],
            cwd=GO_SERVICE_DIR,
            env=env,
            capture_output=True,
            text=True,
        )
        if build.returncode != 0:
            pytest.fail(f"Go redirect fixture failed to compile: {build.stderr}")

        run_env = os.environ.copy()
        run_env.update(
            {
                "GO_BIND": GO_BIND,
                "GO_PORT": GO_PORT,
                "GO_ORIGIN": GO_ORIGIN,
                "ATTACKER_ORIGIN": SINK_ORIGIN,
            }
        )
        process = subprocess.Popen(
            [str(binary)],
            cwd=build_dir,
            env=run_env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        deadline = time.monotonic() + 12
        ready = False
        while time.monotonic() < deadline:
            if process.poll() is not None:
                pytest.fail("Go redirect fixture exited before becoming healthy")
            try:
                response = httpx.get(GO_HEALTH_URL, timeout=0.35)
                if response.status_code == 200 and response.json().get("status") == "ok":
                    ready = True
                    break
            except httpx.HTTPError:
                time.sleep(0.1)
        if not ready:
            process.terminate()
            pytest.fail("Go redirect fixture did not become healthy on localhost:8191")

        yield GO_ORIGIN
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()


def _get(origin: str, path: str, next_value: str) -> httpx.Response:
    return httpx.get(
        f"{origin}{path}",
        params={"next": next_value},
        follow_redirects=False,
        timeout=3,
    )


def test_go_service_health_reports_real_runtime(go_service):
    response = httpx.get(GO_HEALTH_URL, timeout=2)
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["service"] == "go-url-parser"
    assert body["go"].startswith("go1.")


def test_http_redirect_unvalidated_and_secure_control(go_service):
    sink = f"{SINK_ORIGIN}/collect?case=go-http-redirect"

    vulnerable = _get(go_service, "/go/http-redirect", sink)
    assert vulnerable.status_code == 302
    assert vulnerable.headers["location"] == sink

    rejected = _get(go_service, "/go/http-redirect-safe", sink)
    assert rejected.status_code == 400

    accepted = _get(go_service, "/go/http-redirect-safe", "/dashboard")
    assert accepted.status_code == 302
    assert accepted.headers["location"] == f"{go_service}/dashboard"


def test_parse_request_uri_scheme_relative_bypass_and_secure_control(go_service):
    # url.ParseRequestURI reports an empty Host for "//host/path", so a
    # Host-based "is this relative?" check treats the scheme-relative sink as a
    # safe local path. The raw value is emitted and a browser resolves it to the
    # sink origin.
    scheme_relative = "//localhost:8183/collect?case=go-pruri"
    vulnerable = _get(go_service, "/go/parse-request-uri", scheme_relative)
    assert vulnerable.status_code == 302
    assert vulnerable.headers["location"] == scheme_relative

    # The secure counterpart uses url.Parse, which reads "localhost:8183" as the
    # authority, and rejects it.
    rejected = _get(go_service, "/go/parse-request-uri-safe", scheme_relative)
    assert rejected.status_code == 400

    accepted = _get(go_service, "/go/parse-request-uri-safe", "/dashboard")
    assert accepted.status_code == 302
    assert accepted.headers["location"] == f"{go_service}/dashboard"


def test_prefix_userinfo_authority_confusion_and_secure_control(go_service):
    # The raw-string prefix check passes because the crafted value starts with
    # the trusted origin, but url.Parse reads the authority after the "@" as the
    # sink.
    crafted = "http://localhost:8191@localhost:8183/collect?case=go-prefix"
    vulnerable = _get(go_service, "/go/prefix-authority", crafted)
    assert vulnerable.status_code == 302
    assert vulnerable.headers["location"] == crafted

    rejected = _get(go_service, "/go/exact-origin-safe", crafted)
    assert rejected.status_code == 400

    accepted = _get(go_service, "/go/exact-origin-safe", f"{go_service}/dashboard")
    assert accepted.status_code == 302
    assert accepted.headers["location"] == f"{go_service}/dashboard"


def test_host_only_port_confusion_and_secure_control(go_service):
    # u.Hostname() == "localhost" ignores the port, so the sink (a different
    # port on the same host) is accepted.
    sink = f"{SINK_ORIGIN}/collect?case=go-host"
    vulnerable = _get(go_service, "/go/host-only", sink)
    assert vulnerable.status_code == 302
    assert vulnerable.headers["location"] == sink

    unrelated_local_port = _get(go_service, "/go/host-only", "http://localhost:9999/collect")
    assert unrelated_local_port.status_code == 400

    rejected = _get(go_service, "/go/exact-origin-safe", sink)
    assert rejected.status_code == 400


def test_backslash_relative_browser_differential_and_secure_control(go_service):
    # Go's net/url does not fold a backslash to a forward slash, so "/\\host"
    # passes a single-leading-slash "relative path" guard, yet the browser
    # normalizes it to "//host" (scheme-relative to the sink).
    backslash = "/\\localhost:8183/collect?case=go-bs"
    vulnerable = _get(go_service, "/go/relative-prefix", backslash)
    assert vulnerable.status_code == 302
    assert vulnerable.headers["location"] == backslash

    rejected_backslash = _get(go_service, "/go/relative-safe", backslash)
    assert rejected_backslash.status_code == 400

    rejected_network_path = _get(go_service, "/go/relative-safe", "//localhost:8183/collect")
    assert rejected_network_path.status_code == 400

    accepted = _get(go_service, "/go/relative-safe", "/dashboard")
    assert accepted.status_code == 302
    assert accepted.headers["location"] == f"{go_service}/dashboard"


def test_control_characters_are_rejected_by_secure_controls(go_service):
    # Go's url.Parse rejects embedded control characters outright; the secure
    # controls also refuse them defensively before validating.
    tabbed = "/da\tshboard"
    assert _get(go_service, "/go/relative-safe", tabbed).status_code == 400
    assert _get(go_service, "/go/exact-origin-safe", tabbed).status_code == 400
