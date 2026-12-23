# SAML SSO service — integration notes

A new, self-contained FastAPI app modelling three SAML Web-Browser-SSO
weaknesses (RelayState open redirect, message signing, request-state binding)
and their secure counterparts. It lives entirely under
`redirect_academy/saml_service/` and does **not** edit any shared file.

- Port: **8193** (`SAML_PORT` / `SAML_ORIGIN` already present in `config.py`).
- Origin label: **`saml`** (already in the manifest `Case.origin` Literal).
- Runtime: pure Python + FastAPI (no external SAML library, no sidecar).

## Launch / serve

```bash
python -m uvicorn redirect_academy.saml_service:app --host 127.0.0.1 --port 8193
# health check:
curl -s http://127.0.0.1:8193/health   # {"service":"saml","status":"ok","origin":"http://localhost:8193"}
```

The CLI/`serve` wiring, if the integration owner wants it, can import
`redirect_academy.saml_service:app` the same way `idp` is imported.

## Exact pytest fixture (as used in `tests/test_saml.py`)

```python
@pytest.fixture(scope="session")
def saml_service():
    try:
        if httpx.get("http://127.0.0.1:8193/health", timeout=0.35).status_code == 200:
            yield "http://127.0.0.1:8193"; return
    except httpx.HTTPError:
        pass
    process = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "redirect_academy.saml_service:app",
         "--host", "127.0.0.1", "--port", "8193"],
        cwd=PROJECT, env={**os.environ, "PYTHONUNBUFFERED": "1"},
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if process.poll() is not None:
            pytest.fail("SAML service exited before becoming healthy")
        try:
            r = httpx.get("http://127.0.0.1:8193/health", timeout=0.35)
            if r.status_code == 200 and r.json().get("status") == "ok":
                break
        except httpx.HTTPError:
            time.sleep(0.1)
    else:
        process.terminate(); pytest.fail("SAML service did not become healthy")
    yield "http://127.0.0.1:8193"
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
```

An in-process alternative (no subprocess) also works:

```python
from redirect_academy.saml_service import app as saml_app
httpx.AsyncClient(transport=httpx.ASGITransport(app=saml_app), base_url="http://127.0.0.1:8193")
```

## Proposed compose snippet (port 8193) — UNVERIFIED (no Docker daemon)

```yaml
  saml:
    build:
      context: .
      dockerfile: redirect_academy/saml_service/Dockerfile   # not yet authored
    command: >-
      python -m uvicorn redirect_academy.saml_service:app --host 0.0.0.0 --port 8193
    environment:
      LAB_BIND: "0.0.0.0"
      SAML_PORT: "8193"
      SAML_ORIGIN: "http://localhost:8193"
      ATTACKER_ORIGIN: "http://localhost:8183"
    ports:
      - "127.0.0.1:8193:8193"
```

> Docker/Compose integration is **UNVERIFIED**: the Docker daemon is unavailable
> in this environment, so neither a Dockerfile nor the compose service above has
> been built or run. A reverse-proxy-free Python image analogous to the other
> Python services should suffice.

## Endpoint / case table

| case_id | path | expected | vulnerability / control |
|---|---|---|---|
| `saml-relaystate-open` | `/saml/acs` | vulnerable | Redirects to raw browser-supplied `RelayState`. |
| `safe-saml-relaystate-token` | `/saml/acs-relaystate-safe` | safe | `RelayState` must be a server-issued opaque token → allowlisted path. |
| `saml-sig-skip` | `/saml/acs-unverified` | vulnerable | Trusts the `Destination` inside an **unsigned** forgeable `SAMLResponse`. |
| `safe-saml-sig-verify` | `/saml/acs-signed` | safe | Verifies HMAC-SHA256 signature (XML-DSig stand-in) + allowlisted `Destination`. |
| `saml-unsolicited` | `/saml/acs-unsolicited` | vulnerable | Accepts an unsolicited response, honors its `RelayState` (forced redirect). |
| `safe-saml-solicited` | `/saml/acs-solicited` | safe | Binds response to a single-use outstanding `InResponseTo` request id. |

Helper endpoints (not cases): `GET /saml/sp/login` (issues `request_id` +
opaque `relay_state`) and `GET /saml/idp/sso` (mints a signed `SAMLResponse`).
These exist so the secure happy-paths can be driven end-to-end.

`PROPOSED_CASES` and `PROPOSED_CONTROL_PAIRS` are in `proposed_cases.py`. The
`saml-` / `safe-saml-` id prefixes map to the manifest's existing
`saml-relaystate` family in `manifest._family_id`. They are distinct from the
pre-existing `saml-relay` / `safe-saml-relay` portal-origin case ids.

## Synthetic-vs-real notes (read honestly)

- **Signatures are an HMAC-SHA256 stand-in for XML-DSig.** We HMAC
  `SAMLResponse || "|" || RelayState` with a shared secret. This is a real,
  verifiable integrity check but it is **not** XML canonicalization (Exclusive
  C14N), **not** asymmetric IdP signing/certificate validation, and **not**
  assertion encryption. See `signing.py`.
- **SAMLResponse XML is a hand-built minimal subset** (`messages.py`): a
  `<samlp:Response>` with `InResponseTo`, `Destination`, a `StatusCode` and a
  tiny `<saml:Assertion>`/`NameID`. No conditions, audience restriction, or
  real subject confirmation. Parsed with the stdlib XML parser (no external
  entity expansion); inputs are small and synthetic.
- **No authentication happens.** `NameID` is a fixed lab marker; no real users,
  sessions, tokens or credentials exist.
- **State is in-process** (module-level dicts for opaque RelayState tokens and
  outstanding request ids), adequate for a single-worker lab process; it resets
  on restart. A multi-worker deployment would need shared storage.
