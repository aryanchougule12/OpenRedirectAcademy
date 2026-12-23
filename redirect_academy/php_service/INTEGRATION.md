# PHP 8.3 runtime fixtures — integration guide

This directory contains a self-contained, runtime-backed PHP sidecar for the
Open Redirect Academy. It is implemented and tested in isolation on branch
`claude/exp-php`. No shared/aggregation file was modified; everything the
integrator needs to wire it in is described here.

- Service origin: `http://localhost:8192` (port `PHP_PORT`, already reserved in
  `config.py` as `8192`, origin `PHP_ORIGIN`).
- Sink: `ATTACKER_ORIGIN = http://localhost:8183`.
- Runtime: PHP 8.3 built-in web server (`php -S`). No extensions required.

## Files owned by this slice

| File | Purpose |
|---|---|
| `redirect_academy/php_service/router.php` | The PHP router: `/health`, an inventory page, and all vulnerable + secure routes. |
| `redirect_academy/php_service/Dockerfile` | `php:8.3-cli` image for Compose. **UNVERIFIED** — no Docker daemon in this environment. |
| `redirect_academy/php_service/proposed_cases.py` | `PROPOSED_CASES` + `PROPOSED_CONTROL_PAIRS` to merge into `manifest.py`. |
| `tests/test_php_service.py` | Live HTTP tests; starts the real `php -S` server (skips if `php` absent). |

## Launch steps (manual)

```bash
cd /home/user/wt/exp-php
PHP_ORIGIN=http://localhost:8192 ATTACKER_ORIGIN=http://localhost:8183 \
  php -S 127.0.0.1:8192 -t redirect_academy/php_service \
      redirect_academy/php_service/router.php
# health check
curl -s http://127.0.0.1:8192/health
# -> {"service":"php-redirect-fixtures","status":"ok","php":"8.3.6","origin":"http://localhost:8192"}
```

## Run the tests

```bash
cd /home/user/wt/exp-php
.venv/bin/pytest -q tests/test_php_service.py
```

The test module owns its own session fixture (`php_service`) that boots the real
server and tears it down. It reuses an already-running server on `:8192` if one
is healthy. It `pytest.skip`s the whole module when `php` is not on PATH.

## Case matrix (one row per route)

| case_id | route | method/param | mechanism | expected | control |
|---|---|---|---|---|---|
| `php-header-location` | `/php/header-location` | GET `url` | `header("Location: $url")`, no validation | vulnerable | `php-safe-same-origin` |
| `php-parse-url-host-only` | `/php/parse-url-host` | GET `url` | `parse_url()` host-only allowlist (port dropped) | vulnerable | `php-safe-same-origin` |
| `php-filter-validate-url` | `/php/filter-validate` | GET `url` | `FILTER_VALIDATE_URL` misused as allowlist | vulnerable | `php-safe-filter-allowlist` |
| `php-strpos-substring` | `/php/substring` | GET `url` | `strpos()` substring trust (`evil/good`) | vulnerable | `php-safe-same-origin` |
| `php-prefix-userinfo` | `/php/prefix-authority` | GET `url` | trusted-prefix check, user-info (`good@evil`) bypass | vulnerable | `php-safe-same-origin` |
| `php-relative-network-path` | `/php/relative-prefix` | GET `url` | leading-slash guard accepts `//host` | vulnerable | `php-safe-relative` |
| `php-safe-same-origin` | `/php/same-origin-safe` | GET `url` | `parse_url()` exact scheme+host+port, no user-info | safe | — |
| `php-safe-filter-allowlist` | `/php/filter-allowlist-safe` | GET `url` | `FILTER_VALIDATE_URL` + exact origin allowlist | safe | — |
| `php-safe-relative` | `/php/relative-safe` | GET `url` | single-rooted relative path only | safe | — |

6 vulnerable + 3 secure counterparts. Every vulnerable route maps to a secure
control in `PROPOSED_CONTROL_PAIRS`.

### PHP-specific notes

- `parse_url()` returns `host = "localhost"` for both `localhost:8192` and
  `localhost:8183` because it strips the port; a host-only allowlist therefore
  cannot distinguish the sink. The secure control compares scheme **and** host
  **and** port.
- `FILTER_VALIDATE_URL` only validates URL *syntax*: `http://localhost:8183/...`
  is a perfectly valid URL, so using it as an allowlist is an open redirect.
- `header()` has rejected CR/LF in header values since PHP 5.1.2, so Location
  response-splitting via embedded newlines is blocked by the runtime. These
  fixtures model authority/host confusion, which `header()` does not defend
  against.

## Proposed `manifest.py` changes (integration stage)

Append the entries from `proposed_cases.py` into the `CASES` tuple and
`_CONTROL_PAIRS` dict. Also note for whoever maintains the shared tests:

- `redirect_academy/manifest.py`: `Case.origin` Literal already lists `"php"`,
  and `as_dicts()` already maps `origin == "php"` to runtime `"php8.3"`. Adding
  the 9 cases makes `len(CASES)` grow by 9 (6 vulnerable, 3 safe).
- `tests/test_ground_truth.py` hardcodes `len(CASES) == 113`, `vulnerable == 65`,
  `safe == 48`, and allowlists for `origin`/`runtime`. These must be updated to
  the new totals and must add `"php"` / `"php8.3"`.
- `tests/test_evaluator.py` hardcodes `vulnerable == 65` / `safe == 48` in the
  manifest summary assertion; update to the new totals.

`_family_id()` has no PHP branch, so the PHP vulnerable cases currently fall into
family `"other"` and the safe ones into `"safe-navigation-control"`. The
integrator may optionally add a `php-url-validation` family branch.

## Proposed `compose.yaml` service snippet (UNVERIFIED — no Docker daemon)

```yaml
  php-parser:
    build:
      context: .
      dockerfile: redirect_academy/php_service/Dockerfile
    environment:
      PHP_BIND: 0.0.0.0
      PHP_PORT: 8192
      PHP_ORIGIN: http://localhost:8192
      ATTACKER_ORIGIN: http://localhost:8183
    ports:
      - "127.0.0.1:8192:8192"
    healthcheck:
      test:
        - CMD
        - php
        - -r
        - "exit(@file_get_contents('http://127.0.0.1:8192/health') === false ? 1 : 0);"
      interval: 10s
      timeout: 5s
      retries: 5
      start_period: 5s
    depends_on:
      academy:
        condition: service_healthy
    restart: unless-stopped
```

## Proposed CI step (`.github/workflows/ci.yml`)

`ubuntu-latest` ships PHP CLI, so no install is usually needed. To be explicit
and version-pinned, add before the test step:

```yaml
      - name: Set up PHP
        uses: shivammathur/setup-php@v2
        with:
          php-version: "8.3"
```

Then `pytest -q -m "not browser"` already picks up `tests/test_php_service.py`
(the module starts its own `php -S` server). If PHP is somehow unavailable the
module skips rather than fails.
