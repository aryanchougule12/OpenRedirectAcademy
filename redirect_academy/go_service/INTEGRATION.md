# Go net/http redirect fixture — integration guide

Runtime-backed Go 1.27 sidecar exercising open-redirect validation mistakes that
are specific to the Go standard library (`net/url`, `net/http`). It listens on
`http://localhost:8191` (origin label `go`, runtime `go1.27`). Only the Go
standard library is used, so `go build` works fully offline.

Owned files (nothing shared is edited by the agent):

- `redirect_academy/go_service/main.go` — the server
- `redirect_academy/go_service/go.mod` — module `academy/goservice`, `go 1.27`
- `redirect_academy/go_service/Dockerfile` — image (Docker UNVERIFIED, see below)
- `redirect_academy/go_service/proposed_cases.py` — proposed manifest entries
- `tests/test_go_service.py` — runtime-backed tests (fixture lives inside this file)

## Launch / manual run

```bash
cd redirect_academy/go_service
GO_BIND=127.0.0.1 GO_PORT=8191 GO_ORIGIN=http://localhost:8191 \
  ATTACKER_ORIGIN=http://localhost:8183 go run .
# health:
curl -s http://127.0.0.1:8191/health
# {"go":"go1.27.5","origin":"http://localhost:8191","service":"go-url-parser","status":"ok"}
```

Environment variables (all optional, defaults shown): `GO_BIND=127.0.0.1`,
`GO_PORT=8191`, `GO_ORIGIN=http://localhost:8191`,
`ATTACKER_ORIGIN=http://localhost:8183`. The service binds loopback only.
`goservice --check` performs an HTTP GET of `/health` and exits non-zero on
failure (for use as a container healthcheck).

## Test fixture (compile-then-run, mirrors the Java sidecar)

The pytest session fixture lives in `tests/test_go_service.py` (not in
`conftest.py`). It:

1. reuses an already-running server on 8191 if `/health` is healthy;
2. otherwise `pytest.skip`s when `go` is not on `PATH`;
3. `go build -o <tempdir>/goservice .` (with `GOPROXY=off`, `GOTOOLCHAIN=local`
   for an offline, deterministic build), run from the `go_service` directory;
4. runs the binary on `127.0.0.1:8191`, polls `/health` until healthy;
5. `yield`s the origin, then terminates the process on teardown.

Tests hit the real server over HTTP with `follow_redirects=False` and assert the
`Location` header on the **first** response.

```
cd /home/user/wt/exp-go
.venv/bin/pytest -q tests/test_go_service.py
# 7 passed
```

## Proposed manifest entries

See `proposed_cases.py` (`PROPOSED_CASES`, `PROPOSED_CONTROL_PAIRS`). Append the
5 vulnerable + 4 safe `Case` rows to `manifest.CASES` and the 5 pairs to
`manifest._CONTROL_PAIRS`. `manifest.as_dicts()` already maps `origin == "go"`
to runtime `go1.27`, and the `Case.origin` Literal already includes `"go"`.

Integration-stage note: the shared ground-truth tests
(`tests/test_ground_truth.py`, `tests/test_evaluator.py`) hardcode the case
counts (113 / 65 vulnerable / 48 safe) and an origin/runtime allow-set that
excludes `go` / `go1.27`. After appending these entries the integrator must bump
those counts to 122 / 70 / 52 and add `"go"` and `"go1.27"` to the two sets.
`manifest._family_id()` has no `go` branch, so these cases currently fall into
`other` (vulnerable) / `safe-navigation-control` (safe); add a `go-*` branch if
a dedicated family is desired.

### Case table (one row per case)

| case_id | route | input | expected | secure counterpart | Go-specific behaviour |
|---|---|---|---|---|---|
| go-http-redirect-open | `/go/http-redirect` | `next` query | vulnerable | safe-go-http-redirect | `http.Redirect(w,r,next,302)` with no validation |
| go-parserequesturi-host-empty | `/go/parse-request-uri` | `next` query | vulnerable | safe-go-parse-authority | `url.ParseRequestURI("//host")` Host=="" while `url.Parse` reads the authority |
| go-prefix-userinfo | `/go/prefix-authority` | `next` query | vulnerable | safe-go-exact-origin | raw `strings.HasPrefix` trusted-origin check vs userinfo authority shift |
| go-host-only-port | `/go/host-only` | `next` query | vulnerable | safe-go-exact-origin | `u.Hostname()` checked, `u.Port()` ignored |
| go-backslash-relative | `/go/relative-prefix` | `next` query | vulnerable | safe-go-relative | Go keeps `/\`; browser folds it to `//` (scheme-relative) |
| safe-go-http-redirect | `/go/http-redirect-safe` | `next` query | safe | — | validates before `http.Redirect`; accepts relative or exact origin |
| safe-go-parse-authority | `/go/parse-request-uri-safe` | `next` query | safe | — | uses `url.Parse`; rejects `//host`; clean rooted paths only |
| safe-go-exact-origin | `/go/exact-origin-safe` | `next` query | safe | — | exact scheme/host/port, no userinfo |
| safe-go-relative | `/go/relative-safe` | `next` query | safe | — | rejects backslash, controls, scheme/authority/userinfo |

## Proposed compose snippet (Docker UNVERIFIED)

Add under `services:` in `compose.yaml`:

```yaml
  go-parser:
    build:
      context: .
      dockerfile: redirect_academy/go_service/Dockerfile
    environment:
      GO_BIND: 0.0.0.0
      GO_PORT: 8191
      GO_ORIGIN: http://localhost:8191
      ATTACKER_ORIGIN: http://localhost:8183
    ports:
      - "127.0.0.1:8191:8191"
    healthcheck:
      test: ["CMD", "./goservice", "--check"]
      interval: 10s
      timeout: 5s
      retries: 5
      start_period: 5s
    depends_on:
      academy:
        condition: service_healthy
    restart: unless-stopped
```

## Proposed CI step

In `.github/workflows/ci.yml`, add the Go toolchain to the `test` job
(alongside the existing `setup-node` / `setup-java` steps):

```yaml
      - uses: actions/setup-go@v5
        with:
          go-version: "1.27"
```

No separate build step is required: `tests/test_go_service.py` compiles the
binary itself. The existing `pytest -q -m "not browser"` step then runs the Go
tests against the real server.

## Docker status

UNVERIFIED. No Docker daemon was available in the development environment, so the
`Dockerfile` and the proposed compose service were not built or run. The Go
binary, the pytest fixture, and all route behaviours were verified by compiling
and running the real server locally (see test output).
