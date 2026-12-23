# Apache httpd 2.4 redirect fixture — integration notes

This service adds a **real** Apache httpd 2.4 reverse-proxy / redirect surface to
the Open Redirect Academy lab. Everything is loopback-only and every vulnerable
route can reach only the local Academy sink (`http://localhost:8183`) or the
Apache origin itself.

- Runtime label: `apache2.4` (via `origin="apache"`, already accepted by
  `redirect_academy.manifest.Case` and the `as_dicts()` runtime map).
- Port: **8190** (`config.APACHE_PORT`, `config.APACHE_ORIGIN`).
- Owned files: `redirect_academy/apache_service/**`, `tests/test_apache_service.py`.
- Proposed manifest data: `redirect_academy/apache_service/proposed_cases.py`
  (`PROPOSED_CASES`, `PROPOSED_CONTROL_PAIRS`).

## What runs

`redirect_academy/apache_service/conf.py` renders a self-contained `httpd.conf`
into a tempdir ServerRoot. It loads **only** the modules it needs; `mod_unixd`
and `mod_log_config` are compiled statically into the Ubuntu `apache2` binary
(`apache2 -l`) and must **not** be `LoadModule`d. Loaded `.so` modules:

`mpm_event` (falls back to `worker`/`prefork`), `authz_core`, `mime`, `env`,
`alias`, `rewrite`, `headers`, `proxy`, `proxy_http`.

Proxy cases forward to the Python portal backend (`http://127.0.0.1:8181`),
which builds its `Location` from the forwarded `Host` / `X-Forwarded-Host`.

## Launch steps (manual)

```bash
# 1. portal backend (needed only for the /proxy/* cases)
python -m redirect_academy serve      # ports 8181-8184

# 2. apache fixture on 127.0.0.1:8190
python -m redirect_academy.apache_service.launcher
# honours APACHE_BIND / APACHE_PORT / APACHE_ORIGIN / PORTAL_BACKEND env vars

curl -s http://127.0.0.1:8190/health
# {"service": "apache-redirect-fixture", "status": "ok"}
```

The test fixture renders the same config directly and starts `apache2` with
`apache2 -d <ServerRoot> -f <conf> -DFOREGROUND`. When pytest runs as root,
Apache drops to `www-data` and the ServerRoot (a `/tmp/academy-apache-*`
tempdir, kept world-traversable) is chmod-adjusted so the dropped user can read
it and write its logs.

## Fixture code

The session fixtures live **inside** `tests/test_apache_service.py`
(`portal_backend` starts the Python lab; `apache_server` renders the config and
runs apache2, skipping if the binary is missing). The exact, in-use code is:

```python
@pytest.fixture(scope="session")
def apache_server(portal_backend):
    binary = _apache_binary()
    if binary is None:
        pytest.skip("Apache httpd 2.4 (apache2/httpd) is required ...")
    modules_dir = find_modules_dir()
    if modules_dir is None:
        pytest.skip("Could not locate the Apache loadable modules directory")
    mpm = pick_mpm_module(modules_dir)
    if mpm is None:
        pytest.skip("No Apache MPM module (event/worker/prefork) is available")

    server_root = Path(tempfile.mkdtemp(prefix="academy-apache-"))
    logs_dir = server_root / "logs"; logs_dir.mkdir()
    (server_root / "health.json").write_text('{"service": "apache-redirect-fixture", "status": "ok"}\n')

    run_user, run_group = _run_identity()
    conf_text = render_config(
        server_root=str(server_root), pid_file=str(server_root / "httpd.pid"),
        error_log=str(logs_dir / "error.log"), bind=BIND, port=APACHE_PORT,
        apache_origin=APACHE_ORIGIN, portal_backend=PORTAL_BACKEND,
        modules_dir=modules_dir, mpm_module=mpm,
        run_user=run_user, run_group=run_group,
    )
    conf_path = server_root / "httpd.conf"; conf_path.write_text(conf_text)
    if run_user is not None:
        for path in (server_root, logs_dir):
            os.chmod(path, 0o777)
        for child in server_root.iterdir():
            os.chmod(child, 0o666 if child.is_file() else 0o777)

    subprocess.run([binary, "-d", str(server_root), "-f", str(conf_path), "-t"],
                   capture_output=True, text=True, check=True)
    process = subprocess.Popen(
        [binary, "-d", str(server_root), "-f", str(conf_path), "-DFOREGROUND"],
        cwd=str(server_root), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if not _wait_health(APACHE_HEALTH_URL, time.monotonic() + 15, process):
        process.terminate(); pytest.fail("Apache fixture did not become healthy ...")
    yield APACHE_BASE
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
    shutil.rmtree(server_root, ignore_errors=True)
```

Tests assert the `Location` header on the **first** response with
`follow_redirects=False`.

## Cases (one row per proposed manifest entry)

| case_id | path | surface | expected | mechanism |
| --- | --- | --- | --- | --- |
| apache-rewrite-query-reflect | /go?u= | query | vulnerable | `RewriteRule [R]` reflects captured `%{QUERY_STRING}` `u=` into external `Location` |
| apache-rewrite-query-allowlist | /go-safe?u= | query | safe | `RewriteCond` same-origin allowlist, else fixed `/dashboard` |
| apache-redirectmatch-reflect | /alias/{destination} | path | vulnerable | `RedirectMatch` reflects captured absolute URL (`MergeSlashes off`) |
| apache-redirectmatch-fixed | /alias-safe/{destination} | path | safe | `RedirectMatch` to a fixed same-origin route, input ignored |
| apache-proxy-preserve-host | /proxy/host | Host | vulnerable | `ProxyPreserveHost On` forwards client `Host` to host-reflecting backend |
| apache-proxy-fixed-host | /proxy/host-safe | Host | safe | default `ProxyPreserveHost Off` → backend sees its own host |
| apache-proxy-forwarded-host | /proxy/header | X-Forwarded-Host | vulnerable | default `ProxyAddHeaders On` sets `X-Forwarded-Host` from client `Host` |
| apache-proxy-pinned-forwarded-host | /proxy/header-safe | X-Forwarded-Host | safe | `ProxyAddHeaders Off` + `RequestHeader` pins XFH to Apache origin |
| apache-encoded-slash-passthrough | /enc/{destination} | path | vulnerable | `AllowEncodedSlashes NoDecode` lets encoded URL reach reflecting backend |
| apache-encoded-slash-rejected | /enc-safe/{destination} | path | safe | `mod_rewrite` guard rejects encoded `%2f`/`%5c`/`%3a` with 400 |

Control pairs (`PROPOSED_CONTROL_PAIRS`): reflect→allowlist, redirectmatch→fixed,
preserve-host→fixed-host, forwarded-host→pinned, encoded-passthrough→rejected.

### Appending to `manifest.py`

Inside a `# === BEGIN apache ===` / `# === END apache ===` block, construct a
`Case(**d)` for each dict in `PROPOSED_CASES` and merge `PROPOSED_CONTROL_PAIRS`
into `_CONTROL_PAIRS`. Field order already matches `Case`
(`case_id, path, method, parameter, surface, kind, expected, level, note, origin`).

## Proposed compose snippet (UNVERIFIED — no Docker daemon available)

```yaml
  apache-proxy:
    build:
      context: .
      dockerfile: redirect_academy/apache_service/Dockerfile
    environment:
      APACHE_BIND: 0.0.0.0
      APACHE_PORT: 8190
      APACHE_ORIGIN: http://localhost:8190
      PORTAL_BACKEND: http://academy:8181
    ports:
      - "127.0.0.1:8190:8190"
    healthcheck:
      test:
        - CMD
        - python
        - -c
        - "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8190/health', timeout=2).read()"
      interval: 10s
      timeout: 5s
      retries: 5
      start_period: 5s
    depends_on:
      academy:
        condition: service_healthy
    restart: unless-stopped
```

The `Dockerfile` (`redirect_academy/apache_service/Dockerfile`) is **UNVERIFIED**:
there is no Docker daemon in this environment, so it was never built or run.

## Proposed CI step (minimal)

```yaml
      - name: Install Apache httpd
        run: sudo apt-get update && sudo apt-get install -y apache2

      - name: Apache redirect fixture tests
        run: .venv/bin/pytest -q tests/test_apache_service.py
```

(GitHub Actions `runner` is non-root, so Apache keeps the `runner` identity and
the `User`/`Group` directives are omitted automatically; a 0700 tempdir works
there. Install Apache before running the suite.)
