# nginx 1.24 reverse-proxy fixtures — integration notes

This service adds real nginx-layer open-redirect coverage. A private, loopback-only
nginx instance runs on `127.0.0.1:8189` (`NGINX_PORT` in `config.py`). Four
vulnerable routes each have a secure counterpart (8 proposed cases total).

Owned files (safe to lift/merge):

- `redirect_academy/nginx_service/nginx.conf.template` — config with `__TOKENS__`.
- `redirect_academy/nginx_service/launcher.py` — `render_config()` + `nginx_binary()`.
- `redirect_academy/nginx_service/entrypoint.sh` + `Dockerfile` — container image (UNVERIFIED, no Docker daemon here).
- `redirect_academy/nginx_service/proposed_cases.py` — `PROPOSED_CASES`, `PROPOSED_CONTROL_PAIRS`.
- `tests/test_nginx_service.py` — fixtures (below) + real-HTTP tests.

## How to launch the service manually

```sh
python -c "from pathlib import Path; from redirect_academy.nginx_service.launcher \
import render_config; render_config(Path('/tmp/acad-nginx'))"
/usr/sbin/nginx -p /tmp/acad-nginx -c /tmp/acad-nginx/nginx.conf      # foreground
curl -s http://127.0.0.1:8189/health                                 # -> ok
```

The proxy header-trust case (C) needs the Python portal upstream on `127.0.0.1:8181`
(`python -m redirect_academy serve`). The other three families are nginx-only.

## Exact pytest fixtures (lift into tests/conftest.py as-is)

The fixtures live in `tests/test_nginx_service.py`. For conftest integration, the
`nginx_service` fixture should depend on the existing session `live_services`
fixture instead of the self-contained `portal_backend` fixture below. Both are
shown; pick one.

```python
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
        cwd=PROJECT, env=env,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline and not _portal_ready():
        time.sleep(0.2)
    if not _portal_ready():
        process.terminate()
        pytest.skip("Could not start the Python portal backend on loopback")
    yield
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()


@pytest.fixture(scope="session")
def nginx_service(portal_backend):   # in conftest: depend on `live_services`
    """Render the config and run a private nginx instance on 127.0.0.1:8189."""
    binary = nginx_binary()
    if not Path(binary).exists() and shutil.which(binary) is None:
        pytest.skip(f"nginx binary not found ({binary}); install nginx 1.24")
    prefix = Path(tempfile.mkdtemp(prefix="academy-nginx-"))
    conf = render_config(prefix, port=NGINX_PORT, portal_host="127.0.0.1",
                         portal_port=PORTAL_PORT)
    process = subprocess.Popen(
        [binary, "-p", str(prefix), "-c", str(conf)],
        cwd=PROJECT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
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
```

## Proposed compose.yaml service snippet

The portal backend is the existing `academy` service. nginx listens on all
interfaces inside the container but is published only on the host loopback.

```yaml
  nginx-proxy:
    build:
      context: .
      dockerfile: redirect_academy/nginx_service/Dockerfile
    environment:
      NGINX_LISTEN_ADDR: 0.0.0.0
      NGINX_PORT: 8189
      PORTAL_HOST: academy
      PORTAL_PORT: 8181
    ports:
      - "127.0.0.1:8189:8189"
    healthcheck:
      test: ["CMD", "sh", "-c", "wget -qO- http://127.0.0.1:8189/health | grep -q ok"]
      interval: 10s
      timeout: 5s
      retries: 5
      start_period: 5s
    depends_on:
      academy:
        condition: service_healthy
    restart: unless-stopped
```

NOTE: Docker build/run is UNVERIFIED (no Docker daemon in the dev environment).

## Proposed CI step (ubuntu-latest)

nginx is preinstalled on ubuntu-latest runners; the apt step is a safety net.

```yaml
      - name: Install nginx
        run: sudo apt-get update && sudo apt-get install -y nginx
      - name: Run nginx reverse-proxy redirect tests
        run: .venv/bin/pytest -q tests/test_nginx_service.py
```

The launcher honours `NGINX_BINARY` if the runner's nginx is not at
`/usr/sbin/nginx`.

## Case table

| case_id | route | vuln/safe | what it shows | expected evidence |
|---|---|---|---|---|
| nginx-return-arg | `GET /nginx/redirect/arg?url=` | vuln | `return 302 $arg_url` reflects query into Location | 302, `Location: http://evil.example/collect` |
| nginx-return-arg-safe | `GET /nginx/redirect/arg-safe?url=` | safe | `map` allowlist: same-origin path only, else `/dashboard` | 302, same-origin Location |
| nginx-rewrite-dest | `GET /nginx/rewrite?dest=` | vuln | `rewrite ^ $arg_dest redirect` to external host | 302, `Location: http://evil.example/collect` |
| nginx-rewrite-dest-safe | `GET /nginx/rewrite-safe?dest=` | safe | rewrite target from validated allowlist `map` | 302, same-origin Location |
| nginx-proxy-forwarded-host | `GET /nginx/proxy/forwarded-host` + `X-Forwarded-Host` | vuln | proxy forwards XFH to portal backend that builds Location | 302, `Location: http://evil.example/collect` |
| nginx-proxy-forwarded-host-safe | `GET /nginx/proxy/forwarded-host-safe` + `X-Forwarded-Host` | safe | Host pinned, X-Forwarded-* stripped | 302, `Location: /dashboard` |
| nginx-canonical-host | `GET /nginx/canonical` + `Host` | vuln | `return 302 $scheme://$host$uri` trusts client Host | 302, `Location: http://evil.example/nginx/canonical` |
| nginx-canonical-host-safe | `GET /nginx/canonical-safe` + `Host` | safe | authority pinned to fixed service origin | 302, `Location: http://localhost:8189/...` |

All assertions read the Location header of the FIRST response (no redirect
following).

## Finding: pure-nginx normalization redirects stay same-origin

A `merge_slashes` / protocol-relative (`//evil.example`) normalization trick does
NOT yield a cross-origin open redirect in nginx: `return`/`rewrite` absolutize any
leading-slash target against the configured host (e.g. `//evil.example/x` becomes
`http://127.0.0.1:8189//evil.example/x`, whose authority is the local host). An
external redirect therefore requires either an absolute-URL value (families A/B),
a trusted forwarded header reaching a backend (C), or a trusted `$host` (D). The
Host-header canonical-redirect case (D) is the closest honest representative of
the request-normalization/authority-trust class and is a true external redirect.
