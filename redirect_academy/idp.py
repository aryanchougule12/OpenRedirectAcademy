"""Synthetic OAuth/OpenID provider used for redirect_uri training exercises."""

from __future__ import annotations

from urllib.parse import urlencode

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from .config import IDP_ORIGIN, PORTAL_ORIGIN
from .oauth_service import app as _oauth_app

app = FastAPI(title="Open Redirect Academy – Synthetic Identity Provider", docs_url=None, redoc_url=None)

# Mount the standalone realistic OAuth2/OIDC authorization server so the lab
# serves its routes under /oauth2 (kept separate from the legacy /authorize and
# /logout training endpoints below). See redirect_academy.oauth_service.
app.mount("/oauth2", _oauth_app)


@app.get("/")
async def index() -> dict[str, str]:
    return {
        "service": "synthetic identity provider",
        "status": "ok",
        "warning": "Only non-authenticating lab codes are issued. No real accounts or tokens exist.",
    }


@app.get("/health")
async def health() -> dict[str, str]:
    return {"service": "idp", "status": "ok", "origin": IDP_ORIGIN}


@app.get("/authorize")
async def authorize(request: Request):
    client_id = request.query_params.get("client_id", "")
    redirect_uri = request.query_params.get("redirect_uri", "")
    mode = request.query_params.get("mode", "vulnerable")
    state = request.query_params.get("state", "")

    if client_id != "academy-client":
        return JSONResponse({"error": "invalid_client"}, status_code=400)
    if mode == "secure":
        if redirect_uri != f"{PORTAL_ORIGIN}/oauth/callback":
            return JSONResponse({"error": "invalid_redirect_uri"}, status_code=400)
    else:
        # Deliberately weak: a prefix check rather than an exact registered URI.
        if not redirect_uri.startswith(PORTAL_ORIGIN):
            return JSONResponse({"error": "invalid_redirect_uri"}, status_code=400)

    # This is a synthetic marker, not an authentication code and cannot be
    # exchanged for a real token. It exists only to show the redirect impact.
    code = "ACADEMY-DEMO-CODE-NOT-A-REAL-CREDENTIAL"
    separator = "&" if "?" in redirect_uri else "?"
    query = {"code": code}
    if state:
        query["state"] = state
    destination = f"{redirect_uri}{separator}{urlencode(query)}"
    return RedirectResponse(destination, status_code=302)


@app.get("/logout")
async def logout(request: Request):
    """Synthetic OIDC RP-Initiated Logout redirect exercise.

    The lab uses a non-authenticating marker in place of a real ID Token. This
    endpoint exists to exercise post_logout_redirect_uri handling only; it is
    not a complete OpenID Provider logout or session-management implementation.
    """
    client_id = request.query_params.get("client_id", "")
    redirect_uri = request.query_params.get("post_logout_redirect_uri", "")
    mode = request.query_params.get("mode", "vulnerable")
    state = request.query_params.get("state", "")
    id_token_hint = request.query_params.get("id_token_hint", "")

    if client_id != "academy-client":
        return JSONResponse({"error": "invalid_client"}, status_code=400)

    # This marker is deliberately not a JWT and cannot authenticate a user.
    # It is a fixture gate only; it provides no real session legitimacy.
    if id_token_hint != "ACADEMY-LOGOUT-HINT-NOT-A-REAL-TOKEN":
        return JSONResponse({"error": "invalid_logout_hint"}, status_code=400)

    registered_post_logout_uri = f"{PORTAL_ORIGIN}/signed-out"
    if mode == "secure":
        # Secure control: the complete URI must exactly match registration.
        if redirect_uri != registered_post_logout_uri:
            return JSONResponse({"error": "invalid_post_logout_redirect_uri"}, status_code=400)
    else:
        # Deliberately weak: origin-prefix matching accepts userinfo confusion.
        if not redirect_uri.startswith(PORTAL_ORIGIN):
            return JSONResponse({"error": "invalid_post_logout_redirect_uri"}, status_code=400)

    destination = redirect_uri
    if state:
        separator = "&" if "?" in destination else "?"
        destination = f"{destination}{separator}{urlencode({'state': state})}"
    return RedirectResponse(destination, status_code=302)


@app.get("/consent", response_class=HTMLResponse)
async def consent_preview() -> str:
    return """<!doctype html><html><body><h1>Demo consent screen</h1>
<p>This is a synthetic training screen. It does not authenticate users or issue credentials.</p>
</body></html>"""
