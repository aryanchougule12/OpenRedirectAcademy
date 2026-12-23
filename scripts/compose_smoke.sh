#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"
COMPOSE=(docker compose --project-directory "$ROOT_DIR" -f "$ROOT_DIR/compose.yaml")

cleanup() {
  local status=$?
  trap - EXIT
  if [[ $status -ne 0 ]]; then
    "${COMPOSE[@]}" logs --no-color || true
  fi
  "${COMPOSE[@]}" down --volumes --remove-orphans || true
  exit "$status"
}
trap cleanup EXIT

"${COMPOSE[@]}" up --build --detach

wait_for_healthy_services() {
  python3 - <<'PY'
import json
import subprocess
import time
from urllib.request import urlopen

services = {
    "academy": ("http://127.0.0.1:8181/health", "http://127.0.0.1:8182/health", "http://127.0.0.1:8183/health", "http://127.0.0.1:8184/health"),
    "node-parser": ("http://127.0.0.1:8185/health",),
    "java-parser": ("http://127.0.0.1:8186/health",),
    "aspnet-parser": ("http://127.0.0.1:8187/health",),
    "spring-parser": ("http://127.0.0.1:8188/health",),
    "nginx-proxy": ("http://127.0.0.1:8189/health",),
    "apache-proxy": ("http://127.0.0.1:8190/health",),
    "go-parser": ("http://127.0.0.1:8191/health",),
    "php-parser": ("http://127.0.0.1:8192/health",),
    "saml-service": ("http://127.0.0.1:8193/health",),
}

def endpoint_is_healthy(url: str) -> bool:
    try:
        with urlopen(url, timeout=2) as response:
            body = response.read().decode("utf-8").strip()
            if body == "ok":
                return response.status == 200
            payload = json.loads(body)
            return response.status == 200 and payload.get("status") == "ok"
    except Exception:
        return False

def container_is_running(service: str) -> bool:
    result = subprocess.run(
        ["docker", "compose", "ps", "--quiet", service],
        check=False,
        capture_output=True,
        text=True,
    )
    container_id = result.stdout.strip()
    if result.returncode != 0 or not container_id:
        return False
    status = subprocess.run(
        ["docker", "inspect", "--format", "{{.State.Status}}", container_id],
        check=False,
        capture_output=True,
        text=True,
    )
    return status.returncode == 0 and status.stdout.strip() == "running"

for attempt in range(90):
    endpoints_ok = all(
        endpoint_is_healthy(url)
        for service_urls in services.values()
        for url in service_urls
    )
    containers_ok = all(container_is_running(name) for name in services)
    if endpoints_ok and containers_ok:
        print("All thirteen HTTP health endpoints are healthy and all ten Compose containers are running.")
        break
    time.sleep(1)
else:
    raise SystemExit("Compose services did not all become healthy within 90 seconds.")
PY
}

wait_for_healthy_services

assert_loopback_publication() {
  local service="$1"
  local port="$2"
  local published
  published="$("${COMPOSE[@]}" port "$service" "$port")"
  if [[ ! "$published" =~ ^127\.0\.0\.1:[0-9]+$ ]]; then
    printf 'Expected %s:%s to publish on 127.0.0.1; got %s\n' "$service" "$port" "$published" >&2
    return 1
  fi
}

for spec in \
  "academy 8181" "academy 8182" "academy 8183" "academy 8184" \
  "node-parser 8185" "java-parser 8186" \
  "aspnet-parser 8187" "spring-parser 8188" \
  "nginx-proxy 8189" "apache-proxy 8190" "go-parser 8191" \
  "php-parser 8192" "saml-service 8193"; do
  read -r service port <<<"$spec"
  assert_loopback_publication "$service" "$port"
done

python3 - <<'PY'
import json
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener, urlopen

# Authoritative learner-path source. This module imports only the standard
# library (no FastAPI), so it is importable here without installing the package.
from redirect_academy.learning import CHALLENGES

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        return None

opener = build_opener(NoRedirect)

def fetch(url: str) -> tuple[int, object, bytes]:
    try:
        with opener.open(url, timeout=4) as response:
            return response.status, response.headers, response.read()
    except HTTPError as error:
        return error.code, error.headers, error.read()

def method_request(method: str, path: str, payload: dict | None = None):
    body = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if body is not None else {}
    request = Request("http://127.0.0.1:8181" + path, data=body, headers=headers, method=method)
    try:
        with opener.open(request, timeout=4) as response:
            return response.status, response.headers, response.read()
    except HTTPError as error:
        return error.code, error.headers, error.read()

# The public learner page is present, but must not expose the private answer key.
with urlopen("http://127.0.0.1:8181/academy", timeout=4) as response:
    page = response.read().decode("utf-8")
panel_count = page.count('class="challenge panel"')
expected_exercises = len(CHALLENGES)
assert response.status == 200 and panel_count == expected_exercises, (
    f"academy page rendered {panel_count} challenge panels, "
    f"expected {expected_exercises} (len of redirect_academy.learning.CHALLENGES)"
)
assert "ground_truth" not in page.lower() and "data-expected=" not in page.lower()
assert "secure_control_id" not in page and "case_id" not in page

# Exercise one intentionally vulnerable route on each runtime family.
portal_target = "http://localhost:8183/collect?case=compose-python"
status, headers, _ = fetch(
    "http://127.0.0.1:8181/redirect/raw?" + urlencode({"url": portal_target})
)
assert status == 302 and headers.get("Location") == portal_target

# Method-specific redirects: inspect the original response without following it.
method_target = "http://localhost:8183/collect?case=compose-method"
status, headers, body = method_request(
    "HEAD", "/redirect/head?" + urlencode({"next": method_target})
)
assert status == 302 and headers.get("Location") == method_target and body == b""
status, _, _ = method_request(
    "HEAD", "/redirect/head-safe?" + urlencode({"next": method_target})
)
assert status == 400
status, headers, body = method_request(
    "HEAD", "/redirect/head-safe?" + urlencode({"next": "/dashboard"})
)
assert status == 302 and headers.get("Location") == "http://localhost:8181/dashboard" and body == b""

status, headers, _ = method_request("PUT", "/redirect/put", {"next": method_target})
assert status == 307 and headers.get("Location") == method_target
status, _, _ = method_request("PUT", "/redirect/put-safe", {"next": method_target})
assert status == 400
status, headers, _ = method_request("PUT", "/redirect/put-safe", {"next": "/dashboard"})
assert status == 307 and headers.get("Location") == "http://localhost:8181/dashboard"

status, headers, _ = method_request("PATCH", "/redirect/patch", {"next": method_target})
assert status == 308 and headers.get("Location") == method_target
status, _, _ = method_request("PATCH", "/redirect/patch-safe", {"next": method_target})
assert status == 400
status, headers, _ = method_request("PATCH", "/redirect/patch-safe", {"next": "/dashboard"})
assert status == 308 and headers.get("Location") == "http://localhost:8181/dashboard"

status, headers, _ = method_request(
    "DELETE", "/redirect/delete?" + urlencode({"next": method_target})
)
assert status == 303 and headers.get("Location") == method_target
status, _, _ = method_request(
    "DELETE", "/redirect/delete-safe?" + urlencode({"next": method_target})
)
assert status == 400
status, headers, _ = method_request(
    "DELETE", "/redirect/delete-safe?" + urlencode({"next": "/dashboard"})
)
assert status == 303 and headers.get("Location") == "http://localhost:8181/dashboard"

node_target = "http:///localhost:8183/collect?case=compose-node"
status, headers, _ = fetch(
    "http://127.0.0.1:8185/framework/node/legacy-triple-slash?"
    + urlencode({"next": node_target})
)
assert status == 302 and headers.get("Location") == node_target

java_target = "http://localhost:8183/collect?case=compose-java"
status, headers, _ = fetch(
    "http://127.0.0.1:8186/framework/java/uri-host-only?"
    + urlencode({"next": java_target})
)
assert status == 302 and headers.get("Location") == java_target
status, _, _ = fetch(
    "http://127.0.0.1:8186/framework/java/uri-host-only?"
    + urlencode({"next": "http://localhost:9999/collect?case=blocked-unrelated-port"})
)
assert status == 400, f"Java host-only fixture allowed an unrelated local port: {status}"

# Matching secure controls must reject those same external destinations.
status, _, _ = fetch(
    "http://127.0.0.1:8185/framework/node/whatwg-triple-safe?"
    + urlencode({"next": node_target})
)
assert status == 400, f"Node secure parser control returned {status}, expected 400"

status, _, _ = fetch(
    "http://127.0.0.1:8186/framework/java/exact-origin-safe?"
    + urlencode({"next": java_target})
)
assert status == 400, f"Java exact-origin control returned {status}, expected 400"

status, _, _ = fetch(
    "http://127.0.0.1:8186/framework/java/relative-safe?"
    + urlencode({"next": "//localhost:8183/collect?case=compose-java-safe"})
)
assert status == 400, f"Java relative-path control returned {status}, expected 400"

aspnet_target = "http://localhost:8183/collect?case=compose-aspnet"
status, headers, _ = fetch(
    "http://127.0.0.1:8187/framework/aspnet/host-only?"
    + urlencode({"next": aspnet_target})
)
assert status == 302 and headers.get("Location") == aspnet_target
status, _, _ = fetch(
    "http://127.0.0.1:8187/framework/aspnet/host-only?"
    + urlencode({"next": "http://localhost:9999/collect?case=blocked-unrelated-port"})
)
assert status == 400, f"ASP.NET Core host-only fixture allowed an unrelated local port: {status}"
status, _, _ = fetch(
    "http://127.0.0.1:8187/framework/aspnet/exact-origin-safe?"
    + urlencode({"next": aspnet_target})
)
assert status == 400, f"ASP.NET Core exact-origin control returned {status}, expected 400"
aspnet_network = "//localhost:8183/collect?case=compose-aspnet-relative"
status, headers, _ = fetch(
    "http://127.0.0.1:8187/framework/aspnet/relative-prefix?"
    + urlencode({"next": aspnet_network})
)
assert status == 302 and headers.get("Location") == aspnet_network
status, _, _ = fetch(
    "http://127.0.0.1:8187/framework/aspnet/relative-safe?"
    + urlencode({"next": aspnet_network})
)
assert status == 400, f"ASP.NET Core relative control returned {status}, expected 400"

spring_target = "http://localhost:8188@localhost:8183/collect?case=compose-spring"
status, headers, _ = fetch(
    "http://127.0.0.1:8188/framework/spring/prefix-authority?"
    + urlencode({"next": spring_target})
)
assert status == 302 and headers.get("Location") == spring_target
status, _, _ = fetch(
    "http://127.0.0.1:8188/framework/spring/exact-origin-safe?"
    + urlencode({"next": spring_target})
)
assert status == 400, f"Spring exact-origin control returned {status}, expected 400"
spring_network = "//localhost:8183/collect?case=compose-spring-relative"
status, headers, _ = fetch(
    "http://127.0.0.1:8188/framework/spring/relative-prefix?"
    + urlencode({"next": spring_network})
)
assert status == 302 and headers.get("Location") == spring_network
status, _, _ = fetch(
    "http://127.0.0.1:8188/framework/spring/relative-safe?"
    + urlencode({"next": spring_network})
)
assert status == 400, f"Spring relative control returned {status}, expected 400"

# Expansion runtime/proxy services: each is built as its own container and
# all published host ports remain loopback-only.
nginx_target = "http://localhost:8183/collect"
status, headers, _ = fetch(
    "http://127.0.0.1:8189/nginx/redirect/arg?" + urlencode({"url": nginx_target})
)
assert status == 302 and headers.get("Location") == nginx_target, (status, headers.get("Location"))
status, headers, _ = fetch(
    "http://127.0.0.1:8189/nginx/redirect/arg-safe?" + urlencode({"url": nginx_target})
)
assert status == 302 and "/dashboard" in headers.get("Location", "")

apache_target = "http://localhost:8183/collect"
status, headers, _ = fetch(
    "http://127.0.0.1:8190/go?" + urlencode({"u": apache_target})
)
assert status == 302 and headers.get("Location") == apache_target, (status, headers.get("Location"))
status, headers, _ = fetch(
    "http://127.0.0.1:8190/go-safe?" + urlencode({"u": apache_target})
)
assert status == 302 and headers.get("Location", "").endswith("/dashboard")

go_target = "http://localhost:8183/collect"
status, headers, _ = fetch(
    "http://127.0.0.1:8191/go/http-redirect?" + urlencode({"next": go_target})
)
assert status == 302 and headers.get("Location") == go_target, (status, headers.get("Location"))
status, _, _ = fetch(
    "http://127.0.0.1:8191/go/http-redirect-safe?" + urlencode({"next": go_target})
)
assert status == 400

php_target = "http://localhost:8183/collect"
status, headers, _ = fetch(
    "http://127.0.0.1:8192/php/header-location?" + urlencode({"url": php_target})
)
assert status == 302 and headers.get("Location") == php_target, (status, headers.get("Location"))
status, _, _ = fetch(
    "http://127.0.0.1:8192/php/header-location?" + urlencode({"url": "https://evil.example/collect"})
)
assert status == 400

saml_target = "http://localhost:8183/collect"
status, headers, _ = fetch(
    "http://127.0.0.1:8193/saml/acs-relaystate-open?"
    + urlencode({"RelayState": saml_target})
)
assert status == 302 and headers.get("Location") == saml_target, (status, headers.get("Location"))
status, _, _ = fetch(
    "http://127.0.0.1:8193/saml/acs-relaystate-safe?"
    + urlencode({"RelayState": saml_target})
)
assert status == 400
status, _, _ = fetch(
    "http://127.0.0.1:8193/saml/idp/sso?"
    + urlencode({"destination": "https://evil.example/collect"})
)
assert status == 400

print("Compose smoke checks passed: learner page and vulnerable/secure Python, Node, Java, ASP.NET Core, Spring, nginx, Apache, Go, PHP and SAML fixtures.")
PY

# Verify the full stack can recover cleanly after a container restart.
"${COMPOSE[@]}" restart
wait_for_healthy_services
printf 'Compose integration smoke test passed.\n'
