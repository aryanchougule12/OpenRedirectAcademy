# OAuth2/OIDC authorization server — integration notes

A new standalone FastAPI app lives at `redirect_academy/oauth_service/` and
exposes `app` (`from redirect_academy.oauth_service import app`). It is kept
separate from `redirect_academy/idp.py` so the OAuth2/OIDC authorization-code
flow and its `redirect_uri` / `post_logout_redirect_uri` validation can be
studied on their own.

**Nothing in this directory edits any shared file.** The orchestrator decides
how to mount/serve it and whether to merge the proposed cases.

## How to mount / serve (PROPOSED — not implemented in shared files)

Two options; pick one at integration:

1. **Dedicated origin (preferred, matches the existing multi-service layout).**
   A port/origin is already pre-allocated in `config.py` style (`SAML_PORT`
   8193 is the last used; the OAuth app could take a new `OAUTH_PORT`, e.g.
   8194, with `OAUTH_ORIGIN = f"http://localhost:{OAUTH_PORT}"`). Add a serve
   entry to `cli.py` alongside the other uvicorn targets:

   ```python
   # redirect_academy/cli.py (integration stage only)
   ("redirect_academy.oauth_service:app", OAUTH_PORT),
   ```

   and a `/health` check URL in `tests/conftest.py`'s `HEALTH_URLS` style.
   The app already serves `GET /health -> {"service": "oauth", "status": "ok"}`.

2. **Sub-application mount on the existing IdP** (lighter weight):

   ```python
   # redirect_academy/idp.py (integration stage only)
   from .oauth_service import app as oauth_app
   app.mount("/oauth2", oauth_app)
   ```

   If mounted under `/oauth2`, prefix the proposed-case paths accordingly
   (`/oauth2/authorize`, `/oauth2/logout`).

Docker Compose wiring (a service entry + published loopback port) and the CI
workflow are **reserved for the integration stage** and are **UNVERIFIED**
here: no Docker daemon was available in this environment, so no container build
or compose run was exercised.

## Exact test fixture (in-process ASGI, no port needed)

Already used in `tests/test_oauth_oidc.py`:

```python
import httpx
import pytest_asyncio
from redirect_academy.oauth_service.app import app as oauth_app

@pytest_asyncio.fixture
async def oauth_client():
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=oauth_app),
        base_url="http://oauth.local",
    ) as client:
        yield client
```

Mint a real PKCE pair with the exported helper:
`from redirect_academy.oauth_service.app import s256_challenge`.

## Endpoints

| Method | Path            | Purpose                                                        |
|--------|-----------------|----------------------------------------------------------------|
| GET    | `/authorize`    | Authorization-code request; redirect_uri policy decision point |
| POST   | `/token-marker` | Exchange code marker for a synthetic (non-exchangeable) marker |
| GET    | `/logout`       | OIDC RP-initiated logout; post_logout_redirect_uri decision    |
| GET    | `/health`       | Liveness probe                                                 |
| GET    | `/`             | Service banner + synthetic warning                             |

### `/authorize` query parameters

`response_type=code` (required), `client_id=academy-oauth-client` (required),
`redirect_uri` (required), `state` (required, CSRF), `nonce` (required, OIDC),
`code_challenge` + `code_challenge_method=S256` (required, PKCE),
`mode` (`secure`|`vulnerable`, default `vulnerable`),
`match` (`prefix`|`substring`|`wildcard`, default `prefix`; only meaningful when
`mode=vulnerable`).

> Note for the manifest `_request_recipe`: the OAuth cases here add a `match`
> query param that the existing recipe builder does not model. When merging,
> extend the `oauth-authorization` recipe branch to include
> `"match": "<prefix|substring|wildcard>"` for the vulnerable variants.

## Proposed cases (one row per case)

See `proposed_cases.py` for `PROPOSED_CASES` and `PROPOSED_CONTROL_PAIRS`.

| case_id                          | path                   | parameter                  | mode / match          | expected   | control pair                       |
|----------------------------------|------------------------|----------------------------|-----------------------|------------|------------------------------------|
| oauth-redirect-uri-prefix        | `/authorize`           | redirect_uri               | vulnerable / prefix   | vulnerable | safe-oauth-redirect-uri-exact      |
| oauth-redirect-uri-substring     | `/authorize`           | redirect_uri               | vulnerable / substring| vulnerable | safe-oauth-redirect-uri-exact      |
| oauth-redirect-uri-wildcard      | `/authorize`           | redirect_uri               | vulnerable / wildcard | vulnerable | safe-oauth-redirect-uri-exact      |
| oidc-post-logout-unvalidated     | `/logout`              | post_logout_redirect_uri   | vulnerable            | vulnerable | safe-oidc-post-logout-allowlist    |
| safe-oauth-redirect-uri-exact    | `/authorize?mode=secure` | redirect_uri             | secure                | safe       | (control)                          |
| safe-oidc-post-logout-allowlist  | `/logout?mode=secure`  | post_logout_redirect_uri   | secure                | safe       | (control)                          |

Count: 4 vulnerable + 2 safe = 6 proposed cases; 4 vuln→safe control pairs.

Attacker destinations used by the vulnerable cases (reserved-TLD placeholders):

| match     | attacker redirect_uri                                   |
|-----------|---------------------------------------------------------|
| prefix    | `https://app.academy.example.attacker.test/collect`     |
| substring | `https://login.attacker.test/app.academy.example/cb`    |
| wildcard  | `https://evilacademy.example/collect`                   |
| logout    | `https://attacker.test/landing`                         |

Registered (legitimate) targets:
`https://app.academy.example/oauth/callback` and
`https://app.academy.example/signed-out`.

## Synthetic vs real

**Real (runtime-backed, exercised by `tests/test_oauth_oidc.py`):**

- `redirect_uri` validation logic: exact-match (secure) vs
  prefix / substring / wildcard-suffix (vulnerable). The weak matchers really
  do 302 the authorization code to the attacker host.
- `post_logout_redirect_uri`: unvalidated (vulnerable) vs exact allowlist
  (secure).
- `state` is required and round-tripped unchanged.
- `nonce` is required, bound to the code, and echoed only on a valid exchange.
- PKCE: real `base64url(SHA256(verifier))` S256 check; `plain` is refused and a
  tampered `code_verifier` yields `invalid_grant`.
- Authorization codes are single-use (replay yields `invalid_grant`), and the
  token endpoint re-checks `client_id` and `redirect_uri`.

**Synthetic (deliberately not real):**

- No accounts, passwords, sessions, or consent. No user authentication happens.
- The authorization "code" is a random opaque marker, not bound to any subject.
- `/token-marker` returns `access_marker` / `id_marker` strings that are NOT
  JWTs and grant access to nothing. They cannot be exchanged anywhere real.
- `id_token_hint` for logout is a fixed fixture marker, not a signed ID Token.
- Client registration (`academy-oauth-client` and its redirect URIs) is a
  hard-coded in-memory set. Issued codes are stored in a process-local dict and
  cleared on restart.

**Unverified:**

- Docker / Compose / CI integration — no Docker daemon in this environment.
