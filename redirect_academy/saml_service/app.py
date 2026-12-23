"""Synthetic SAML-style SSO service for RelayState open-redirect training.

This is a NEW FastAPI app (separate from the OAuth/OIDC ``idp`` module). It
models three SAML Web-Browser-SSO weaknesses and their secure counterparts:

1. **RelayState open redirect** -- the ACS redirects to a browser-supplied
   RelayState. Vulnerable: redirects to the raw value. Secure: RelayState must
   be a server-issued opaque token that maps to an allowlisted local path.
2. **Message integrity and destination policy** -- the synthetic HMAC is an
   integrity teaching aid, not XML-DSig or authentication. The secure endpoint
   also enforces the allowlisted Destination; that allowlist is the
   redirect-safety boundary.
3. **Request-state binding (InResponseTo)** -- Vulnerable: accepts an
   unsolicited response and honors its RelayState (forced redirect). Secure:
   requires ``InResponseTo`` to match a single-use outstanding AuthnRequest.

Every assertion here is a non-authenticating lab marker. No real users, tokens,
assertions, certificates or signatures exist.
"""

from __future__ import annotations

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, RedirectResponse

from ..config import SAML_ORIGIN
from . import messages, relaystate, signing

app = FastAPI(
    title="Open Redirect Academy - Synthetic SAML SSO",
    docs_url=None,
    redoc_url=None,
)


@app.get("/")
async def index() -> dict[str, str]:
    return {
        "service": "synthetic saml sso",
        "status": "ok",
        "warning": (
            "Non-authenticating lab only. Signatures are an HMAC stand-in for "
            "XML-DSig; no real assertions, certificates or tokens exist."
        ),
    }


@app.get("/health")
async def health() -> dict[str, str]:
    return {"service": "saml", "status": "ok", "origin": SAML_ORIGIN}


# ---------------------------------------------------------------------------
# SP / IdP helper endpoints: mint the artifacts the secure happy-paths need.
# ---------------------------------------------------------------------------
@app.get("/saml/sp/login")
async def sp_login(request: Request):
    """SP-initiated bootstrap: issue a request id and an opaque RelayState token.

    ``return_to`` must be an allowlisted local path. Returns the outstanding
    request id and the opaque RelayState the browser should carry.
    """
    return_to = request.query_params.get("return_to", "/dashboard")
    if not relaystate.is_allowlisted(return_to):
        return JSONResponse({"error": "return_to is not an allowlisted local path"}, status_code=400)
    request_id = relaystate.issue_request_id()
    relay_state = relaystate.issue_relay_state(return_to)
    return {
        "request_id": request_id,
        "relay_state": relay_state,
        "idp_sso_url": f"{SAML_ORIGIN}/saml/idp/sso",
    }


@app.get("/saml/idp/sso")
async def idp_sso(request: Request):
    """Synthetic IdP: mint a (signed) SAMLResponse for SP- or IdP-initiated SSO.

    Query params:
      * ``destination`` -- the path to embed as the assertion Destination.
      * ``relay_state`` -- the RelayState the response is bound to (signed over).
      * ``in_response_to`` -- set for SP-initiated (solicited) responses; omit
        for IdP-initiated (unsolicited) responses.
    """
    destination = request.query_params.get("destination", "/dashboard")
    if not relaystate.is_allowlisted(destination):
        return JSONResponse(
            {"error": "Destination is not allowlisted"}, status_code=400
        )
    relay_state = request.query_params.get("relay_state", "")
    in_response_to = request.query_params.get("in_response_to") or None
    saml_response = messages.build_saml_response(
        destination=destination, in_response_to=in_response_to
    )
    return {
        "SAMLResponse": saml_response,
        "RelayState": relay_state,
        "Signature": signing.sign(saml_response, relay_state),
        "in_response_to": in_response_to,
    }


# ---------------------------------------------------------------------------
# Case 1 -- RelayState open redirect
# ---------------------------------------------------------------------------
@app.get("/saml/acs-relaystate-open")
async def acs_relaystate_vulnerable(request: Request):
    """VULNERABLE: redirect to the raw browser-supplied RelayState."""
    relay_state = request.query_params.get("RelayState", "")
    if not relay_state:
        return JSONResponse({"error": "missing RelayState"}, status_code=400)
    # Deliberately no validation: RelayState is trusted as a destination.
    return RedirectResponse(relay_state, status_code=302)


@app.get("/saml/acs-relaystate-safe")
async def acs_relaystate_safe(request: Request):
    """SECURE: RelayState must be a server-issued opaque token -> allowlist."""
    relay_state = request.query_params.get("RelayState", "")
    destination = relaystate.resolve_relay_state(relay_state)
    if destination is None:
        return JSONResponse(
            {"error": "RelayState is not a recognized server-issued token"}, status_code=400
        )
    return RedirectResponse(destination, status_code=302)


# ---------------------------------------------------------------------------
# Case 2 -- Message signing (XML-DSig stand-in)
# ---------------------------------------------------------------------------
@app.get("/saml/acs-unverified")
async def acs_signing_vulnerable(request: Request):
    """VULNERABLE: trust the Destination inside an unsigned, forgeable response."""
    saml_response = request.query_params.get("SAMLResponse", "")
    parsed = messages.parse_saml_response(saml_response)
    if parsed is None or parsed.destination is None:
        return JSONResponse({"error": "unreadable SAMLResponse"}, status_code=400)
    # Signature is never checked, so a forged Destination is honored.
    return RedirectResponse(parsed.destination, status_code=302)


@app.get("/saml/acs-signed")
async def acs_signing_safe(request: Request):
    """SECURE: verify the HMAC signature before trusting the response at all."""
    saml_response = request.query_params.get("SAMLResponse", "")
    relay_state = request.query_params.get("RelayState", "")
    signature = request.query_params.get("Signature", "")
    if not signing.verify(saml_response, relay_state, signature):
        return JSONResponse({"error": "invalid or missing message signature"}, status_code=403)
    parsed = messages.parse_saml_response(saml_response)
    if parsed is None or not parsed.status_success:
        return JSONResponse({"error": "unreadable or unsuccessful SAMLResponse"}, status_code=400)
    # Defense in depth: even a signed Destination must be an allowlisted path.
    if parsed.destination is None or not relaystate.is_allowlisted(parsed.destination):
        return JSONResponse({"error": "Destination is not allowlisted"}, status_code=400)
    return RedirectResponse(parsed.destination, status_code=302)


# ---------------------------------------------------------------------------
# Case 3 -- Request-state binding (InResponseTo)
# ---------------------------------------------------------------------------
@app.get("/saml/acs-unsolicited")
async def acs_binding_vulnerable(request: Request):
    """VULNERABLE: accept an unsolicited response and honor its RelayState."""
    saml_response = request.query_params.get("SAMLResponse", "")
    relay_state = request.query_params.get("RelayState", "")
    parsed = messages.parse_saml_response(saml_response)
    if parsed is None:
        return JSONResponse({"error": "unreadable SAMLResponse"}, status_code=400)
    # No InResponseTo binding: an attacker-initiated response forces the redirect.
    return RedirectResponse(relay_state, status_code=302)


@app.get("/saml/acs-solicited")
async def acs_binding_safe(request: Request):
    """SECURE: require InResponseTo to match a single-use outstanding request."""
    saml_response = request.query_params.get("SAMLResponse", "")
    relay_state = request.query_params.get("RelayState", "")
    parsed = messages.parse_saml_response(saml_response)
    if parsed is None:
        return JSONResponse({"error": "unreadable SAMLResponse"}, status_code=400)
    if not relaystate.consume_request_id(parsed.in_response_to):
        return JSONResponse(
            {"error": "unsolicited response: InResponseTo does not match an outstanding request"},
            status_code=400,
        )
    destination = relaystate.resolve_relay_state(relay_state)
    if destination is None:
        return JSONResponse(
            {"error": "RelayState is not a recognized server-issued token"}, status_code=400
        )
    return RedirectResponse(destination, status_code=302)
