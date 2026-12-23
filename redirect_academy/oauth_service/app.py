"""Synthetic OAuth 2.0 / OpenID Connect authorization server for the lab.

This is a NEW standalone FastAPI application, deliberately kept separate from
``redirect_academy.idp`` so that the OAuth2/OIDC authorization-code flow can be
studied on its own. It implements a *genuine* authorization-code flow with
real validation logic, but everything it issues is a non-exchangeable marker:

* The "authorization code" is an opaque random marker. It is not bound to any
  real account and cannot be exchanged for a real access or ID token anywhere.
* The "token marker" returned by ``/token-marker`` is a synthetic string that
  grants no access to anything. It exists only to prove that PKCE, ``state``
  and ``nonce`` are actually enforced end to end.

What is REAL here (actual runtime-backed logic):

* ``state`` (CSRF) is round-tripped and bound to the issued code.
* ``nonce`` is bound to the issued code and echoed back only on a valid
  code + verifier exchange.
* PKCE is enforced with a real SHA-256 S256 challenge/verifier check: a
  tampered ``code_verifier`` is rejected with ``invalid_grant``.
* ``redirect_uri`` validation is real, and is where the intentionally
  vulnerable behaviours live (prefix / substring / wildcard-subdomain match)
  versus the secure exact-match control.
* ``post_logout_redirect_uri`` (OIDC RP-initiated logout) is either left
  unvalidated (vulnerable) or checked against an exact allowlist (secure).

The intentionally weak matchers leak the authorization code (and therefore the
would-be token) to an attacker-controlled host. This is the classic
``redirect_uri`` open-redirect / code-leak vulnerability class.
"""

from __future__ import annotations

import base64
import hashlib
import secrets
from dataclasses import dataclass, field
from urllib.parse import urlencode, urlsplit

from fastapi import FastAPI, Form, Request
from fastapi.responses import JSONResponse, RedirectResponse

# --------------------------------------------------------------------------
# Synthetic client registration. These are reserved-TLD placeholder hosts
# (.example / .test per RFC 2606 / RFC 6761); nothing resolves or authenticates.
# --------------------------------------------------------------------------
REGISTERED_CLIENT_ID = "academy-oauth-client"

# The one and only legitimately registered redirect target.
REGISTERED_REDIRECT_URIS: frozenset[str] = frozenset(
    {"https://app.academy.example/oauth/callback"}
)
# The one and only legitimately registered post-logout target.
REGISTERED_POST_LOGOUT_URIS: frozenset[str] = frozenset(
    {"https://app.academy.example/signed-out"}
)

# Host fragments the weak matchers (wrongly) trust.
_TRUSTED_URI_PREFIX = "https://app.academy.example"
_TRUSTED_SUBSTRING = "app.academy.example"
_TRUSTED_HOST_SUFFIX = "academy.example"  # NOTE: no leading dot -> missing boundary

# Synthetic attacker-controlled destinations used by the paired cases. Each one
# is accepted by exactly one weak matcher but rejected by the secure control.
ATTACKER_REDIRECT_PREFIX = "https://app.academy.example.attacker.test/collect"
ATTACKER_REDIRECT_SUBSTRING = "https://login.attacker.test/app.academy.example/cb"
ATTACKER_REDIRECT_WILDCARD = "https://evilacademy.example/collect"
ATTACKER_POST_LOGOUT = "https://attacker.test/landing"

# A deliberately-not-a-JWT logout legitimacy marker (mirrors idp.py's style).
LOGOUT_HINT_MARKER = "ACADEMY-OIDC-LOGOUT-HINT-NOT-A-REAL-TOKEN"


@dataclass
class _AuthRecord:
    """Synthetic state stored for one issued authorization-code marker."""

    client_id: str
    redirect_uri: str
    code_challenge: str
    code_challenge_method: str
    state: str
    nonce: str
    used: bool = field(default=False)


# In-memory store of issued code markers. Process-local; cleared on restart.
_ISSUED_CODES: dict[str, _AuthRecord] = {}


def s256_challenge(code_verifier: str) -> str:
    """Return the RFC 7636 S256 code_challenge for a code_verifier.

    base64url(SHA256(ascii(code_verifier))) with padding stripped. Exposed as a
    helper so tests (and learners) can mint a real, valid PKCE pair.
    """
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def _redirect_uri_allowed(redirect_uri: str, mode: str, match: str) -> bool:
    """Real redirect_uri validation.

    ``mode == "secure"`` performs an exact match against the registered set.
    ``mode == "vulnerable"`` performs one of three classic weak matchers that
    each accept an attacker-controlled host.
    """
    if mode == "secure":
        # Secure control: the complete URI must exactly equal a registered one.
        return redirect_uri in REGISTERED_REDIRECT_URIS

    if match == "substring":
        # Weak: "is the trusted host mentioned anywhere in the string?"
        return _TRUSTED_SUBSTRING in redirect_uri
    if match == "wildcard":
        # Weak: host-suffix check with no label boundary, so "evilacademy.example"
        # satisfies a rule meant for "*.academy.example".
        host = (urlsplit(redirect_uri).hostname or "").lower()
        return host.endswith(_TRUSTED_HOST_SUFFIX)
    # Default weak matcher: raw string prefix check, so any host that *begins*
    # with the trusted authority (e.g. app.academy.example.attacker.test) passes.
    return redirect_uri.startswith(_TRUSTED_URI_PREFIX)


def _post_logout_allowed(redirect_uri: str, mode: str) -> bool:
    """Real post_logout_redirect_uri validation (secure) or none (vulnerable)."""
    if mode == "secure":
        return redirect_uri in REGISTERED_POST_LOGOUT_URIS
    # Vulnerable: no validation at all; any absolute URL is honoured.
    return True


def create_app() -> FastAPI:
    app = FastAPI(
        title="Open Redirect Academy – Synthetic OAuth2/OIDC Authorization Server",
        docs_url=None,
        redoc_url=None,
    )

    @app.get("/")
    async def index() -> dict[str, str]:
        return {
            "service": "synthetic oauth/oidc authorization server",
            "status": "ok",
            "warning": (
                "Codes and tokens are non-exchangeable training markers. "
                "No real accounts, sessions or credentials exist."
            ),
        }

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"service": "oauth", "status": "ok"}

    @app.get("/authorize")
    async def authorize(request: Request):
        params = request.query_params
        client_id = params.get("client_id", "")
        redirect_uri = params.get("redirect_uri", "")
        response_type = params.get("response_type", "code")
        state = params.get("state", "")
        nonce = params.get("nonce", "")
        code_challenge = params.get("code_challenge", "")
        code_challenge_method = params.get("code_challenge_method", "")
        mode = params.get("mode", "vulnerable")
        match = params.get("match", "prefix")

        # --- Real protocol validation (independent of redirect_uri policy) ---
        if client_id != REGISTERED_CLIENT_ID:
            return JSONResponse({"error": "invalid_client"}, status_code=400)
        if response_type != "code":
            return JSONResponse({"error": "unsupported_response_type"}, status_code=400)
        # CSRF: state is mandatory and is round-tripped untouched.
        if not state:
            return JSONResponse({"error": "invalid_request", "detail": "state required"}, status_code=400)
        # OIDC nonce is mandatory for this synthetic provider.
        if not nonce:
            return JSONResponse({"error": "invalid_request", "detail": "nonce required"}, status_code=400)
        # PKCE is mandatory and only S256 is accepted (no plain downgrade).
        if not code_challenge or code_challenge_method != "S256":
            return JSONResponse(
                {"error": "invalid_request", "detail": "S256 PKCE required"},
                status_code=400,
            )

        # --- redirect_uri policy: the open-redirect decision point ---
        if not _redirect_uri_allowed(redirect_uri, mode, match):
            # On an invalid redirect_uri we MUST NOT redirect to it; return an
            # error directly (per OAuth 2.0 Security BCP).
            return JSONResponse({"error": "invalid_redirect_uri"}, status_code=400)

        # Issue a synthetic, single-use authorization-code marker.
        code = "ACADEMY-OAUTH-CODE-" + secrets.token_urlsafe(18)
        _ISSUED_CODES[code] = _AuthRecord(
            client_id=client_id,
            redirect_uri=redirect_uri,
            code_challenge=code_challenge,
            code_challenge_method=code_challenge_method,
            state=state,
            nonce=nonce,
        )

        query = {"code": code, "state": state}
        separator = "&" if "?" in redirect_uri else "?"
        destination = f"{redirect_uri}{separator}{urlencode(query)}"
        return RedirectResponse(destination, status_code=302)

    @app.post("/token-marker")
    async def token_marker(
        grant_type: str = Form(default=""),
        code: str = Form(default=""),
        redirect_uri: str = Form(default=""),
        client_id: str = Form(default=""),
        code_verifier: str = Form(default=""),
    ):
        """Exchange a code marker for a synthetic token marker.

        This endpoint performs real PKCE, client, redirect_uri and single-use
        checks. It returns a NON-EXCHANGEABLE marker; it authenticates nothing.
        """
        if grant_type != "authorization_code":
            return JSONResponse({"error": "unsupported_grant_type"}, status_code=400)

        record = _ISSUED_CODES.get(code)
        if record is None or record.used:
            # Unknown or replayed code.
            return JSONResponse({"error": "invalid_grant"}, status_code=400)
        if client_id != record.client_id:
            return JSONResponse({"error": "invalid_client"}, status_code=400)
        # redirect_uri at the token endpoint must match the authorize request.
        if redirect_uri != record.redirect_uri:
            return JSONResponse({"error": "invalid_grant", "detail": "redirect_uri mismatch"}, status_code=400)
        # Real PKCE verification: S256(code_verifier) must equal the stored
        # challenge. A tampered verifier fails here.
        if not code_verifier or s256_challenge(code_verifier) != record.code_challenge:
            return JSONResponse({"error": "invalid_grant", "detail": "PKCE failed"}, status_code=400)

        # Single-use: burn the code so it cannot be replayed.
        record.used = True

        return JSONResponse(
            {
                "access_marker": "ACADEMY-ACCESS-MARKER-NOT-A-REAL-TOKEN",
                "id_marker": "ACADEMY-ID-MARKER-NOT-A-REAL-TOKEN",
                "token_type": "synthetic-marker",
                "nonce": record.nonce,
                "state": record.state,
                "warning": "Synthetic marker only; grants no access anywhere.",
            }
        )

    @app.get("/logout")
    async def logout(request: Request):
        """Synthetic OIDC RP-Initiated Logout.

        The ``id_token_hint`` is a fixture gate only (deliberately not a JWT).
        The security-relevant decision is post_logout_redirect_uri handling.
        """
        params = request.query_params
        client_id = params.get("client_id", "")
        redirect_uri = params.get("post_logout_redirect_uri", "")
        state = params.get("state", "")
        id_token_hint = params.get("id_token_hint", "")
        mode = params.get("mode", "vulnerable")

        if client_id != REGISTERED_CLIENT_ID:
            return JSONResponse({"error": "invalid_client"}, status_code=400)
        if id_token_hint != LOGOUT_HINT_MARKER:
            return JSONResponse({"error": "invalid_logout_hint"}, status_code=400)

        if not _post_logout_allowed(redirect_uri, mode):
            return JSONResponse(
                {"error": "invalid_post_logout_redirect_uri"}, status_code=400
            )

        destination = redirect_uri
        if state:
            separator = "&" if "?" in destination else "?"
            destination = f"{destination}{separator}{urlencode({'state': state})}"
        return RedirectResponse(destination, status_code=302)

    return app


app = create_app()
