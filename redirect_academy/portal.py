"""Main intentionally vulnerable target application."""

from __future__ import annotations

import html
import json
import re
from pathlib import Path
from urllib.parse import quote, unquote, urlencode, urljoin, urlsplit

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import (
    HTMLResponse,
    JSONResponse,
    PlainTextResponse,
    RedirectResponse,
    Response,
)
from fastapi.staticfiles import StaticFiles

from .config import (
    ATTACKER_ORIGIN,
    ATTACKER_PORT,
    IDP_ORIGIN,
    JAVA_ORIGIN,
    NODE_ORIGIN,
    PORTAL_ORIGIN,
    PORTAL_PORT,
    SERVICE_PORTS,
)
from .learning import render_academy_html

app = FastAPI(title="Open Redirect Academy – Target Portal", docs_url=None, redoc_url=None)
app.mount("/static", StaticFiles(directory=Path(__file__).parent / "static"), name="static")


def _redirect(destination: str, status_code: int = 302) -> RedirectResponse:
    return RedirectResponse(url=destination, status_code=status_code)


def _redirect_raw_location(destination: str, status_code: int = 302) -> Response:
    """Emit a raw Location value for the browser backslash-normalization case."""
    return Response(content=b"", status_code=status_code, headers={"Location": destination})


def _head_redirect(destination: str, status_code: int = 302) -> Response:
    """Return redirect metadata without a representation body for HEAD requests."""
    return Response(
        content=b"",
        status_code=status_code,
        headers={"Location": destination, "Cache-Control": "no-store"},
    )


async def _json_next_value(request: Request) -> str | None:
    """Read the method-family JSON field and reject malformed/non-string values."""
    try:
        payload = await request.json()
    except (ValueError, UnicodeDecodeError):
        return None
    value = payload.get("next") if isinstance(payload, dict) else None
    return value if isinstance(value, str) and value else None


def _js_literal(value: str) -> str:
    """Serialize a JS string without allowing a literal script-closing tag."""
    return json.dumps(value).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def _query_destination(request: Request, name: str = "url") -> str | None:
    return request.query_params.get(name)


def _clean_relative_path(value: str) -> bool:
    decoded = unquote(value)
    return (
        decoded.startswith("/")
        and not decoded.startswith(("//", "/\\"))
        and "\\" not in decoded
        and not any(ord(char) < 0x20 for char in decoded)
        and not decoded.startswith("/http:")
        and not decoded.startswith("/https:")
    )


def _inventory_html() -> str:
    target = f"{PORTAL_ORIGIN}/dashboard"
    external = f"{ATTACKER_ORIGIN}/collect"
    links = [
        (f"/redirect/raw?url={quote(target, safe='')}", "Continue to dashboard"),
        (f"/redirect/next?next={quote(target, safe='')}", "Return to previous page"),
        (f"/redirect/return-to?returnTo={quote(target, safe='')}", "Return to your account"),
        (f"/redirect/destination?destination={quote(target, safe='')}", "Open saved destination"),
        (f"/redirect/callback?callback={quote(target, safe='')}", "Complete partner callback"),
        (f"/redirect/goto?goto={quote(target, safe='')}", "Go to your workspace"),
        (f"/redirect/target?target={quote(target, safe='')}", "Open selected page"),
        (f"/redirect/out?out={quote(target, safe='')}", "Continue outside this page"),
        (f"/redirect/status/301?url={quote(target, safe='')}", "Open account overview"),
        (f"/redirect/status/302?url={quote(target, safe='')}", "Continue to workspace"),
        (f"/redirect/status/303?url={quote(target, safe='')}", "View account summary"),
        (f"/redirect/status/307?url={quote(target, safe='')}", "Continue request"),
        (f"/redirect/status/308?url={quote(target, safe='')}", "Open saved page"),
        (f"/redirect/refresh?url={quote(target, safe='')}", "Refresh your account"),
        (f"/redirect/meta?url={quote(target, safe='')}", "Continue to account settings"),
        (f"/redirect/js?url={quote(target, safe='')}", "Open account page"),
        (f"/redirect/js-assign?url={quote(target, safe='')}", "View account details"),
        (f"/redirect/js-replace?url={quote(target, safe='')}", "Continue to selected page"),
        (f"/redirect/window-open?url={quote(external, safe='')}", "Open partner site"),
        ("/redirect/original-url", "View linked support page"),
        ("/redirect/host", "Open company home"),
        ("/redirect/forwarded", "Continue to partner"),
        ("/redirect/cookie", "Open saved page"),
        (f"/auth/login?return_to={quote(target, safe='')}", "Sign in to continue"),
        (f"/auth/logout?continue={quote(target, safe='')}", "Sign out and return"),
        (f"/settings/continue?url={quote(target, safe='')}", "Save account preferences"),
        (f"/partners/open?url={quote('http://evil。localhost:8183/collect', safe='')}", "Open partner page"),
        (f"/assets/preview?url={quote('http://2130706433:8183/collect', safe='')}", "Preview shared asset"),
        (f"/account/continue?url={quote(target, safe='')}", "Continue account setup"),
        (f"/navigation/external?url={quote(target, safe='')}", "Open external resource"),
        (f"/partners/launch?url={quote(target, safe='')}", "Launch partner workspace"),
        (f"/identity/return?url={quote(target, safe='')}", "Return from identity service"),
        (f"/session/continue?url={quote(target, safe='')}", "Resume your session"),
        (f"/account/finish?url={quote(target, safe='')}", "Finish account setup"),
        ("/continue/path?next=%2Fdashboard", "Continue to dashboard"),
        (f"/framework/python/host-only?next={quote(f'{ATTACKER_ORIGIN}/collect?case=python-urlsplit-port', safe='')}", "Continue using Python URL parser (port check)"),
        (f"/framework/python/urljoin?next={quote(f'//localhost:{ATTACKER_PORT}/collect?case=python-urljoin-network-path', safe='')}", "Continue using Python URL join"),
        (f"/framework/python/authority-safe?next={quote(f'{PORTAL_ORIGIN}/dashboard', safe='')}", "Continue to exact portal origin (safe)"),
        ("/framework/python/relative-safe?next=%2Fdashboard", "Continue to a safe relative path"),
        (f"{NODE_ORIGIN}/", "Open Node.js URL parser exercises"),
        (f"{JAVA_ORIGIN}/", "Open Java URI parser exercises"),
        ("/saml/acs?RelayState=%2Fdashboard", "Return from single sign-on"),
        (f"/chain/start?next={quote(external, safe='')}", "Continue to partner workspace"),
        (f"/account/home?next={quote(external, safe='')}", "Account home"),
        (f"/partners/logout?next={quote(external, safe='')}", "Sign out of partner"),
        ("/account/continue-safe?next=%2Fdashboard", "Continue within your account"),
        (f"/navigation/approved?url={quote(target, safe='')}", "Open approved destination"),
        (f"/navigation/deny?url={quote(external, safe='')}", "Open unavailable destination"),
        (f"{IDP_ORIGIN}/authorize?client_id=academy-client&redirect_uri={quote(f'{PORTAL_ORIGIN}/oauth/callback', safe='')}", "Sign in with the identity service"),
        (f"{IDP_ORIGIN}/logout?client_id=academy-client&post_logout_redirect_uri={quote(f'{PORTAL_ORIGIN}@localhost:8183/collect?case=oidc-logout', safe='')}&id_token_hint=ACADEMY-LOGOUT-HINT-NOT-A-REAL-TOKEN&state=demo", "Sign out through OpenID Connect (training case)"),
        (f"{IDP_ORIGIN}/logout?client_id=academy-client&mode=secure&post_logout_redirect_uri={quote(f'{PORTAL_ORIGIN}/signed-out', safe='')}&id_token_hint=ACADEMY-LOGOUT-HINT-NOT-A-REAL-TOKEN&state=demo", "Sign out with registered OpenID Connect return URL"),
    ]
    items = "\n".join(f'<li><a href="{html.escape(url, quote=True)}">{html.escape(label)}</a></li>' for url, label in links)
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Northstar Portal</title><link rel="stylesheet" href="/static/style.css"></head>
<body><main class="shell"><header><p class="eyebrow">NORTHSTAR SERVICES</p><h1>Northstar Portal</h1>
<p class="muted">Accounts · Partner access · Identity · {html.escape(PORTAL_ORIGIN)}</p></header>
<section class="panel"><h2>Popular destinations</h2><p>Choose a destination to continue. Some destinations are handled by our partner and identity services.</p>
<ul class="inventory">{items}</ul></section>
<section class="panel"><h2>Account actions</h2>
<form method="post" action="/redirect/post"><label>Continue after this request <input name="next" value="{html.escape(target, quote=True)}"></label><button type="submit">Continue</button></form>
<form method="post" action="/auth/login"><input type="hidden" name="return_to" value="{html.escape(target, quote=True)}"><button type="submit">Sign in and continue</button></form>
<p><a href="/redirect/json">Open account preferences</a></p></section>
<section class="panel"><h2>Additional account pages</h2>
<p><a href="/client/query?url={quote(external, safe='')}">Continue to dashboard</a> ·
<a href="/client/hash#{quote(external, safe='')}">Open selected page</a> ·
<a href="/client/referrer?go=1">Return to referring page</a> ·
<a href="/client/window-name">Continue previous task</a> ·
<a href="/client/postmessage-parent?url={quote(external, safe='')}">Open account window</a></p></section>
<footer>Northstar Portal · Account and partner services</footer></main></body></html>"""


def _academy_guide_html() -> str:
    return render_academy_html()


@app.get("/", response_class=HTMLResponse)
async def index() -> str:
    return _inventory_html()


@app.get("/inventory", response_class=HTMLResponse)
async def inventory() -> str:
    return _inventory_html()


@app.get("/academy", response_class=HTMLResponse)
async def academy_guide() -> str:
    return _academy_guide_html()


@app.get("/dashboard", response_class=HTMLResponse)
async def dashboard() -> str:
    return "<h1>Local dashboard</h1><p>This same-origin destination is a benign control.</p>"


@app.get("/signed-out", response_class=HTMLResponse)
async def signed_out() -> str:
    return "<h1>Signed out</h1><p>Registered post-logout return destination for the synthetic identity provider.</p>"


@app.get("/health")
async def health() -> dict[str, str]:
    return {"service": "portal", "status": "ok", "origin": PORTAL_ORIGIN}


# ---------------------------------------------------------------------------
# Server-side Location response sinks
# ---------------------------------------------------------------------------


@app.get("/redirect/raw")
async def redirect_raw(request: Request) -> Response:
    destination = _query_destination(request) or f"{PORTAL_ORIGIN}/dashboard"
    return _redirect(destination)


@app.get("/redirect/next")
async def redirect_next(request: Request) -> Response:
    destination = request.query_params.get("next", f"{PORTAL_ORIGIN}/dashboard")
    return _redirect(destination)


async def _redirect_alias(request: Request, parameter: str) -> Response:
    destination = request.query_params.get(parameter, f"{PORTAL_ORIGIN}/dashboard")
    return _redirect(destination)


@app.get("/redirect/return-to")
async def redirect_return_to(request: Request) -> Response:
    return await _redirect_alias(request, "returnTo")


@app.get("/redirect/destination")
async def redirect_destination(request: Request) -> Response:
    return await _redirect_alias(request, "destination")


@app.get("/redirect/callback")
async def redirect_callback(request: Request) -> Response:
    return await _redirect_alias(request, "callback")


@app.get("/redirect/goto")
async def redirect_goto(request: Request) -> Response:
    return await _redirect_alias(request, "goto")


@app.get("/redirect/target")
async def redirect_target(request: Request) -> Response:
    return await _redirect_alias(request, "target")


@app.get("/redirect/out")
async def redirect_out(request: Request) -> Response:
    return await _redirect_alias(request, "out")


@app.get("/redirect/alias-safe")
async def redirect_alias_safe() -> Response:
    # Deliberately ignores every supplied alias, regardless of its spelling.
    return _redirect("/dashboard")


@app.get("/redirect/status/{status_code}")
async def redirect_status(status_code: int, request: Request) -> Response:
    if status_code not in {301, 302, 303, 307, 308}:
        return PlainTextResponse("Unsupported redirect status", status_code=400)
    destination = _query_destination(request) or f"{PORTAL_ORIGIN}/dashboard"
    return _redirect(destination, status_code=status_code)


@app.get("/redirect/status-safe/{status_code}")
async def redirect_status_safe(status_code: int) -> Response:
    if status_code not in {301, 302, 303, 307, 308}:
        return PlainTextResponse("Unsupported redirect status", status_code=400)
    return _redirect("/dashboard", status_code=status_code)


@app.get("/redirect/refresh")
async def redirect_refresh(request: Request) -> Response:
    destination = _query_destination(request) or f"{PORTAL_ORIGIN}/dashboard"
    return Response(content="Refresh navigation challenge", status_code=200, headers={"Refresh": f"0; url={destination}"})


@app.get("/redirect/meta", response_class=HTMLResponse)
async def redirect_meta(request: Request) -> str:
    destination = _query_destination(request) or f"{PORTAL_ORIGIN}/dashboard"
    safe_value = html.escape(destination, quote=True)
    return f'<!doctype html><html><head><meta http-equiv="refresh" content="0;url={safe_value}"></head><body><p>Meta refresh challenge</p></body></html>'


@app.get("/redirect/refresh-safe")
async def redirect_refresh_safe(request: Request) -> Response:
    destination = _safe_local_destination(request.query_params.get("url", ""))
    if destination is None:
        return PlainTextResponse("Rejected", status_code=400)
    return Response(content=b"", status_code=200, headers={"Refresh": f"0; url={destination}"})


@app.get("/redirect/meta-safe", response_class=HTMLResponse)
async def redirect_meta_safe(request: Request) -> Response:
    destination = _safe_local_destination(request.query_params.get("url", ""))
    if destination is None:
        return PlainTextResponse("Rejected", status_code=400)
    escaped = html.escape(destination, quote=True)
    return HTMLResponse(
        f'<meta http-equiv="refresh" content="0; url={escaped}"><p>Redirecting locally.</p>'
    )


@app.post("/redirect/post")
async def redirect_post(request: Request) -> Response:
    form = await request.form()
    destination = str(form.get("next", f"{PORTAL_ORIGIN}/dashboard"))
    return _redirect(destination, 303)


@app.post("/redirect/json")
async def redirect_json(request: Request) -> Response:
    try:
        body = await request.json()
    except ValueError:
        return JSONResponse({"error": "Expected JSON"}, status_code=400)
    destination = body.get("destination") if isinstance(body, dict) else None
    if not isinstance(destination, str) or not destination:
        return JSONResponse({"error": "Missing destination"}, status_code=400)
    return _redirect(destination, 302)


@app.api_route("/redirect/head", methods=["HEAD"])
async def redirect_head(request: Request) -> Response:
    destination = request.query_params.get("next", f"{PORTAL_ORIGIN}/dashboard")
    return _head_redirect(destination)


@app.put("/redirect/put")
async def redirect_put(request: Request) -> Response:
    destination = await _json_next_value(request)
    if destination is None:
        return PlainTextResponse("Missing JSON next value", status_code=400)
    return _redirect(destination, 307)


@app.patch("/redirect/patch")
async def redirect_patch(request: Request) -> Response:
    destination = await _json_next_value(request)
    if destination is None:
        return PlainTextResponse("Missing JSON next value", status_code=400)
    return _redirect(destination, 308)


@app.delete("/redirect/delete")
async def redirect_delete(request: Request) -> Response:
    destination = request.query_params.get("next", f"{PORTAL_ORIGIN}/dashboard")
    return _redirect(destination, 303)


@app.get("/redirect/path/{destination:path}")
async def redirect_path(destination: str) -> Response:
    return _redirect(destination)


@app.get("/redirect/header")
async def redirect_header(request: Request) -> Response:
    host = request.headers.get("x-forwarded-host", "")
    if not host:
        return PlainTextResponse("X-Forwarded-Host required", status_code=400)
    scheme = request.headers.get("x-forwarded-proto", "http")
    return _redirect(f"{scheme}://{host}/collect")


@app.get("/redirect/host")
async def redirect_host(request: Request) -> Response:
    host = request.headers.get("host", "")
    if not host:
        return PlainTextResponse("Host required", status_code=400)
    return _redirect(f"http://{host}/collect")


@app.get("/redirect/referer")
async def redirect_referer(request: Request) -> Response:
    destination = request.headers.get("referer")
    if not destination:
        return PlainTextResponse("Referer required", status_code=400)
    return _redirect(destination)


@app.get("/redirect/forwarded")
async def redirect_forwarded(request: Request) -> Response:
    forwarded = request.headers.get("forwarded", "")
    match = re.search(r'(?:^|;)\s*host=\"?([^;\"]+)', forwarded, flags=re.IGNORECASE)
    if not match:
        return PlainTextResponse("Forwarded host required", status_code=400)
    return _redirect(f"http://{match.group(1).strip()}/collect")


@app.get("/redirect/original-url")
async def redirect_original_url(request: Request) -> Response:
    destination = request.headers.get("x-original-url")
    if not destination:
        return PlainTextResponse("X-Original-URL required", status_code=400)
    return _redirect(destination)


@app.get("/redirect/cookie")
async def redirect_cookie(request: Request) -> Response:
    destination = request.cookies.get("redirect_to")
    if not destination:
        return PlainTextResponse("redirect_to cookie required", status_code=400)
    return _redirect(destination)


@app.get("/redirect/hpp")
async def redirect_hpp(request: Request) -> Response:
    values = request.query_params.getlist("next")
    if not values:
        return PlainTextResponse("next required", status_code=400)
    # Deliberate parser differential: the front check reads the first value,
    # while the redirect sink uses the last.
    if not values[0].startswith(PORTAL_ORIGIN):
        return PlainTextResponse("Rejected by front check", status_code=400)
    return _redirect(values[-1])


@app.get("/redirect/array")
async def redirect_array(request: Request) -> Response:
    destination = request.query_params.get("next[]")
    if not destination:
        return PlainTextResponse("next[] required", status_code=400)
    return _redirect(destination)


@app.get("/auth/login", response_class=HTMLResponse)
async def auth_login_preview(request: Request) -> str:
    return_to = html.escape(request.query_params.get("return_to", f"{PORTAL_ORIGIN}/dashboard"), quote=True)
    return f"""<!doctype html><html><body><h1>Academy demo login</h1>
<form method="post" action="/auth/login"><input type="hidden" name="return_to" value="{return_to}">
<button type="submit">Complete synthetic login</button></form></body></html>"""


@app.post("/auth/login")
async def auth_login(request: Request) -> Response:
    form = await request.form()
    destination = str(form.get("return_to", f"{PORTAL_ORIGIN}/dashboard"))
    return _redirect(destination, 303)


@app.get("/auth/logout")
async def auth_logout(request: Request) -> Response:
    destination = request.query_params.get("continue", f"{PORTAL_ORIGIN}/")
    return _redirect(destination)


# ---------------------------------------------------------------------------
# Deliberately weak validators (each represents a separate coding mistake)
# ---------------------------------------------------------------------------


@app.get("/validation/strict")
async def strict_validation_control(request: Request) -> Response:
    destination = _safe_local_destination(request.query_params.get("url", ""))
    if destination is None:
        return PlainTextResponse("Rejected", status_code=400)
    return _redirect(destination)


@app.get("/account/continue")
async def weak_prefix(request: Request) -> Response:
    value = _query_destination(request) or ""
    if value.startswith(PORTAL_ORIGIN):
        return _redirect(value)
    return PlainTextResponse("Rejected", status_code=400)


@app.get("/navigation/external")
async def weak_substring(request: Request) -> Response:
    value = _query_destination(request) or ""
    if "localhost" in value:
        return _redirect(value)
    return PlainTextResponse("Rejected", status_code=400)


@app.get("/partners/launch")
async def weak_hostname_suffix(request: Request) -> Response:
    value = _query_destination(request) or ""
    host = urlsplit(value).hostname or ""
    if host.endswith("localhost"):
        return _redirect(value)
    return PlainTextResponse("Rejected", status_code=400)


@app.get("/identity/return")
async def weak_netloc_suffix(request: Request) -> Response:
    value = _query_destination(request) or ""
    netloc = urlsplit(value).netloc.lower()
    if netloc.endswith(f"localhost:{ATTACKER_PORT}") or netloc.endswith("localhost"):
        return _redirect(value)
    return PlainTextResponse("Rejected", status_code=400)


@app.get("/session/continue")
async def weak_regex(request: Request) -> Response:
    value = _query_destination(request) or ""
    # Intentionally accepts a hostname label containing "localhost" anywhere
    # after the scheme; it is not an origin parser or a boundary-safe match.
    if re.match(r"^https?://[^/]*localhost", value, flags=re.IGNORECASE):
        return _redirect(value)
    return PlainTextResponse("Rejected", status_code=400)


@app.get("/account/finish")
async def weak_decode_once(request: Request) -> Response:
    value = _query_destination(request) or ""
    decoded = unquote(value)
    if decoded.startswith(PORTAL_ORIGIN):
        return _redirect(decoded)
    return PlainTextResponse("Rejected", status_code=400)


@app.get("/settings/continue")
async def weak_control_strip(request: Request) -> Response:
    value = _query_destination(request) or ""
    normalized = value.replace("\t", "").replace("\r", "").replace("\n", "")
    if normalized.startswith(PORTAL_ORIGIN):
        return _redirect(normalized)
    return PlainTextResponse("Rejected", status_code=400)


@app.get("/partners/open")
async def weak_unicode_dot(request: Request) -> Response:
    value = _query_destination(request) or ""
    # ASCII denylist: the browser later normalizes U+3002 to an ASCII dot.
    if "localhost" in value and "evil.localhost" not in value:
        return _redirect(value)
    return PlainTextResponse("Rejected", status_code=400)


@app.get("/assets/preview")
async def weak_numeric_ip(request: Request) -> Response:
    value = _query_destination(request) or ""
    parsed = urlsplit(value)
    if parsed.scheme in {"http", "https"} and (parsed.hostname or "").isdigit():
        return _redirect(value)
    return PlainTextResponse("Rejected", status_code=400)


@app.get("/continue/path")
async def weak_relative_slash(request: Request) -> Response:
    value = request.query_params.get("next", "")
    # Incomplete guard: blocks // but overlooks browser URL normalization of /\\host.
    if value.startswith("/") and not value.startswith("//"):
        return _redirect_raw_location(value)
    return PlainTextResponse("Rejected", status_code=400)


# ---------------------------------------------------------------------------
# Python urllib.parse parser/normalization exercises
# ---------------------------------------------------------------------------


def _is_exact_portal_origin(value: str) -> bool:
    """Validate a fully qualified URL against the exact configured portal origin."""
    try:
        parsed = urlsplit(value)
        return (
            parsed.scheme == "http"
            and parsed.hostname == "localhost"
            and parsed.port == PORTAL_PORT
            and parsed.username is None
            and parsed.password is None
        )
    except ValueError:
        # Invalid ports and malformed authority components are rejected.
        return False


def _safe_local_destination(value: str) -> str | None:
    """Resolve a URL only when it remains on the exact configured portal origin."""
    if not value or value != value.strip() or "\\" in value:
        return None
    if any(char.isspace() or ord(char) < 0x20 or ord(char) == 0x7F for char in value):
        return None
    if _clean_relative_path(value):
        resolved = urljoin(f"{PORTAL_ORIGIN}/", value)
        return resolved if _is_exact_portal_origin(resolved) else None
    return value if _is_exact_portal_origin(value) else None


@app.get("/framework/python/host-only")
async def python_urlsplit_host_only(request: Request) -> Response:
    value = request.query_params.get("next", "")
    try:
        parsed = urlsplit(value)
    except ValueError:
        return PlainTextResponse("Rejected", status_code=400)

    # Deliberately weak: .hostname excludes the port. Every local service uses
    # the same hostname, so this permits the controlled sink on another port.
    if parsed.scheme == "http" and parsed.hostname == "localhost":
        return _redirect(value)
    return PlainTextResponse("Rejected", status_code=400)


@app.get("/framework/python/urljoin")
async def python_urljoin_network_path(request: Request) -> Response:
    value = request.query_params.get("next", "")
    if value.startswith("/"):
        # Deliberately weak: urljoin treats //host/path as a new authority.
        destination = urljoin(f"{PORTAL_ORIGIN}/", value)
        return _redirect(destination)
    return PlainTextResponse("Rejected", status_code=400)


@app.get("/framework/python/authority-safe")
async def python_exact_authority_safe(request: Request) -> Response:
    value = request.query_params.get("next", "")
    if _is_exact_portal_origin(value):
        return _redirect(value)
    return PlainTextResponse("Rejected", status_code=400)


@app.get("/framework/python/relative-safe")
async def python_relative_join_safe(request: Request) -> Response:
    value = request.query_params.get("next", "")
    try:
        supplied = urlsplit(value)
        if (
            supplied.scheme
            or supplied.netloc
            or not supplied.path.startswith("/")
            or supplied.path.startswith("//")
            or "\\" in value
            or any(ord(char) < 0x20 for char in value)
        ):
            return PlainTextResponse("Rejected", status_code=400)

        destination = urljoin(f"{PORTAL_ORIGIN}/", value)
        if not _is_exact_portal_origin(destination):
            return PlainTextResponse("Rejected", status_code=400)
    except ValueError:
        return PlainTextResponse("Rejected", status_code=400)

    return _redirect(destination)


# ---------------------------------------------------------------------------
# Browser-side sinks and source variations
# ---------------------------------------------------------------------------


def _js_navigation_page(title: str, source_expression: str, sink_expression: str) -> str:
    return f"""<!doctype html><html><head><meta charset="utf-8"><title>{html.escape(title)}</title></head>
<body><h1>{html.escape(title)}</h1><p>Client-side redirect exercise. Observe this page in a real browser.</p>
<script>
(() => {{
  const destination = {source_expression};
  if (typeof destination === 'string' && destination.length > 0) {{ {sink_expression} }}
}})();
</script></body></html>"""


def _safe_js_navigation_page(title: str, source_expression: str, sink_expression: str) -> str:
    """Render a browser fixture that accepts only canonical same-origin paths."""
    return rf"""<!doctype html><html><head><meta charset="utf-8"><title>{html.escape(title)}</title></head>
<body><h1>{html.escape(title)}</h1><p>Secure control: only same-origin relative paths are accepted.</p>
<script>
(() => {{
  const supplied = {source_expression};
  function resolveSafePath(value) {{
    if (typeof value !== 'string' || !value.startsWith('/') || value.startsWith('//') ||
        value.includes('\\') || /[\u0000-\u001f\u007f]/.test(value)) return null;
    try {{
      const resolved = new URL(value, window.location.origin);
      return resolved.origin === window.location.origin ? resolved.href : null;
    }} catch (_) {{ return null; }}
  }}
  const destination = resolveSafePath(supplied);
  if (destination !== null) {{ {sink_expression} }}
}})();
</script></body></html>"""


@app.get("/redirect/js", response_class=HTMLResponse)
async def redirect_js(request: Request) -> str:
    destination = request.query_params.get("url", "")
    return _js_navigation_page("JavaScript location.href", _js_literal(destination), "window.location.href = destination;")


@app.get("/redirect/js-assign", response_class=HTMLResponse)
async def redirect_js_assign(request: Request) -> str:
    destination = request.query_params.get("url", "")
    return _js_navigation_page("JavaScript location.assign", _js_literal(destination), "window.location.assign(destination);")


@app.get("/redirect/js-replace", response_class=HTMLResponse)
async def redirect_js_replace(request: Request) -> str:
    destination = request.query_params.get("url", "")
    return _js_navigation_page("JavaScript location.replace", _js_literal(destination), "window.location.replace(destination);")


@app.get("/redirect/window-open", response_class=HTMLResponse)
async def redirect_window_open(request: Request) -> str:
    destination = _js_literal(request.query_params.get("url", ""))
    return f"""<!doctype html><html><body><h1>window.open</h1><button id="go">Open destination</button>
<script>const destination={destination};document.querySelector('#go').addEventListener('click',()=>window.open(destination,'_blank','noopener'));</script></body></html>"""


@app.get("/client/query", response_class=HTMLResponse)
async def client_query() -> str:
    return _js_navigation_page("DOM source: query string", "new URLSearchParams(location.search).get('url')", "window.location.assign(destination);")


@app.get("/client/hash", response_class=HTMLResponse)
async def client_hash() -> str:
    return _js_navigation_page("DOM source: fragment", "decodeURIComponent(location.hash.slice(1))", "window.location.replace(destination);")


@app.get("/client/referrer", response_class=HTMLResponse)
async def client_referrer(request: Request) -> str:
    if request.query_params.get("go") == "1":
        return _js_navigation_page("DOM source: document.referrer", "document.referrer", "window.location.href = destination;")
    return "<h1>Referrer redirect</h1><p>Open this route from a page whose URL is a controlled destination.</p>"


@app.get("/client/window-name", response_class=HTMLResponse)
async def client_window_name() -> str:
    return _js_navigation_page("DOM source: window.name", "window.name", "window.location.assign(destination);")


@app.get("/client/postmessage-frame", response_class=HTMLResponse)
async def client_postmessage_frame() -> str:
    return """<!doctype html><html><body><h1>postMessage redirect sink</h1><script>
window.addEventListener('message', (event) => {
  // Origin validation intentionally omitted for this isolated training target.
  const destination = event.data && event.data.destination;
  if (typeof destination === 'string') window.location.href = destination;
});
</script></body></html>"""


@app.get("/client/postmessage-parent", response_class=HTMLResponse)
async def client_postmessage_parent(request: Request) -> str:
    destination = _js_literal(request.query_params.get("url", ""))
    return f"""<!doctype html><html><body><h1>postMessage source</h1><iframe id="child" src="/client/postmessage-frame"></iframe>
<script>const d={destination};document.querySelector('#child').addEventListener('load',()=>document.querySelector('#child').contentWindow.postMessage({{destination:d}},'*'));</script></body></html>"""


@app.get("/client/query-safe", response_class=HTMLResponse)
async def client_query_safe() -> str:
    return _safe_js_navigation_page(
        "Secure DOM source: query string",
        "new URLSearchParams(location.search).get('url')",
        "window.location.assign(destination);",
    )


@app.get("/client/hash-safe", response_class=HTMLResponse)
async def client_hash_safe() -> str:
    return _safe_js_navigation_page(
        "Secure DOM source: fragment",
        "decodeURIComponent(location.hash.slice(1))",
        "window.location.replace(destination);",
    )


@app.get("/client/referrer-safe", response_class=HTMLResponse)
async def client_referrer_safe(request: Request) -> str:
    if request.query_params.get("go") == "1":
        return _safe_js_navigation_page(
            "Secure DOM source: document.referrer",
            "document.referrer",
            "window.location.href = destination;",
        )
    return "<h1>Secure referrer control</h1><p>External referrers are not accepted as navigation targets.</p>"


@app.get("/client/window-name-safe", response_class=HTMLResponse)
async def client_window_name_safe() -> str:
    return _safe_js_navigation_page(
        "Secure DOM source: window.name",
        "window.name",
        "window.location.assign(destination);",
    )


@app.get("/client/postmessage-frame-safe", response_class=HTMLResponse)
async def client_postmessage_frame_safe() -> str:
    return r"""<!doctype html><html><body><h1>Secure postMessage control</h1><script>
function resolveSafePath(value) {
  if (typeof value !== 'string' || !value.startsWith('/') || value.startsWith('//') ||
      value.includes('\\') || /[\u0000-\u001f\u007f]/.test(value)) return null;
  try { const resolved = new URL(value, location.origin); return resolved.origin === location.origin ? resolved.href : null; }
  catch (_) { return null; }
}
window.addEventListener('message', (event) => {
  if (event.origin !== window.location.origin) return;
  const destination = resolveSafePath(event.data && event.data.destination);
  if (destination !== null) window.location.href = destination;
});
</script></body></html>"""


@app.get("/client/postmessage-parent-safe", response_class=HTMLResponse)
async def client_postmessage_parent_safe(request: Request) -> str:
    destination = _js_literal(request.query_params.get("url", ""))
    return f"""<!doctype html><html><body><h1>Secure postMessage source</h1>
<iframe id="child" src="/client/postmessage-frame-safe"></iframe>
<script>const d={destination};const child=document.querySelector('#child');
child.addEventListener('load',()=>child.contentWindow.postMessage({{destination:d}},location.origin));</script>
</body></html>"""


# ---------------------------------------------------------------------------
# SAML-style RelayState and multi-hop redirect chain
# ---------------------------------------------------------------------------


@app.get("/saml/acs")
async def saml_acs(request: Request) -> Response:
    state = request.query_params.get("RelayState", f"{PORTAL_ORIGIN}/dashboard")
    return _redirect(state)


@app.get("/saml/acs-safe")
async def saml_acs_safe(request: Request) -> Response:
    state = request.query_params.get("RelayState", "/dashboard")
    allowed = {
        "/dashboard", "/signed-out",
        f"{PORTAL_ORIGIN}/dashboard", f"{PORTAL_ORIGIN}/signed-out",
    }
    if state not in allowed:
        return PlainTextResponse("Rejected", status_code=400)
    return _redirect(state)


@app.get("/chain/start")
async def chain_start(request: Request) -> Response:
    destination = request.query_params.get("next", f"{PORTAL_ORIGIN}/dashboard")
    return _redirect(f"/chain/hop-one?{urlencode({'next': destination})}")


@app.get("/chain/hop-one")
async def chain_hop_one(request: Request) -> Response:
    destination = request.query_params.get("next", f"{PORTAL_ORIGIN}/dashboard")
    return _redirect(f"/chain/hop-two?{urlencode({'next': destination})}")


@app.get("/chain/hop-two")
async def chain_hop_two(request: Request) -> Response:
    destination = request.query_params.get("next", f"{PORTAL_ORIGIN}/dashboard")
    return _redirect(destination)


@app.get("/chain/start-safe")
async def chain_start_safe(request: Request) -> Response:
    destination = _safe_local_destination(request.query_params.get("next", "/dashboard"))
    if destination is None:
        return PlainTextResponse("Rejected", status_code=400)
    return _redirect(f"/chain/hop-one-safe?{urlencode({'next': destination})}")


@app.get("/chain/hop-one-safe")
async def chain_hop_one_safe(request: Request) -> Response:
    destination = _safe_local_destination(request.query_params.get("next", "/dashboard"))
    if destination is None:
        return PlainTextResponse("Rejected", status_code=400)
    return _redirect(f"/chain/hop-two-safe?{urlencode({'next': destination})}")


@app.get("/chain/hop-two-safe")
async def chain_hop_two_safe(request: Request) -> Response:
    destination = _safe_local_destination(request.query_params.get("next", "/dashboard"))
    if destination is None:
        return PlainTextResponse("Rejected", status_code=400)
    return _redirect(destination)


# ---------------------------------------------------------------------------
# Server-side redirect-following URL importer: restricted to the lab services.
# This is an SSRF-chain demonstration, not a general-purpose fetch endpoint.
# ---------------------------------------------------------------------------


def _loopback_fetch_url(url: str) -> str | None:
    """Canonicalize a URL only when it targets a configured HTTP lab service.

    This allowlist is intentionally stricter than a normal URL parser: the
    fetcher is a teaching fixture, not a general-purpose URL importer. Reject
    ambiguous syntax before parsing because ``urlsplit`` strips or normalizes
    some control characters on supported Python versions.
    """
    if not url or url != url.strip() or "\\" in url:
        return None
    if any(char.isspace() or ord(char) < 0x20 or ord(char) == 0x7F for char in url):
        return None

    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError:
        return None

    if (
        parsed.scheme != "http"
        or parsed.hostname not in {"localhost", "127.0.0.1"}
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
        or not parsed.netloc
        or port is None
        or port not in SERVICE_PORTS
    ):
        return None

    # Force IPv4 loopback for deterministic local service-to-service requests.
    # The original authority is discarded; path and query remain unchanged.
    path = parsed.path or "/"
    return f"http://127.0.0.1:{port}{path}" + (f"?{parsed.query}" if parsed.query else "")


@app.get("/fetch/preview")
async def fetch_preview(request: Request) -> Response:
    submitted = request.query_params.get("url", "")
    safe_url = _loopback_fetch_url(submitted)
    if safe_url is None:
        return JSONResponse({"error": "Only configured loopback lab services are fetchable"}, status_code=400)
    history: list[str] = []
    current = safe_url
    try:
        async with httpx.AsyncClient(follow_redirects=False, timeout=3.0) as client:
            for _hop in range(6):
                response = await client.get(current)
                location = response.headers.get("location")
                if response.status_code not in {301, 302, 303, 307, 308} or not location:
                    return JSONResponse({
                        "status_code": response.status_code,
                        "final_url": current,
                        "history": history,
                        "body_preview": response.text[:400],
                    })
                history.append(current)
                next_url = urljoin(current, location)
                current = _loopback_fetch_url(next_url) or ""
                if not current:
                    return JSONResponse({"error": "A redirect hop left the configured loopback lab services", "history": history}, status_code=400)
    except (httpx.HTTPError, ValueError) as exc:
        return JSONResponse({"error": f"Lab fetch failed: {type(exc).__name__}"}, status_code=502)
    return JSONResponse({"error": "Redirect chain exceeded the lab hop limit", "history": history}, status_code=400)


# ---------------------------------------------------------------------------
# Matched safe controls for the injection surfaces above.
# ---------------------------------------------------------------------------


@app.post("/redirect/post-safe")
async def redirect_post_safe(request: Request) -> Response:
    form = await request.form()
    destination = str(form.get("next", ""))
    if not _clean_relative_path(destination):
        return PlainTextResponse("Rejected", status_code=400)
    return _redirect(destination, status_code=303)


@app.post("/redirect/json-safe")
async def redirect_json_safe(request: Request) -> Response:
    try:
        payload = await request.json()
    except (ValueError, UnicodeDecodeError):
        return PlainTextResponse("Rejected", status_code=400)
    destination = payload.get("destination") if isinstance(payload, dict) else None
    if not isinstance(destination, str) or not _clean_relative_path(destination):
        return PlainTextResponse("Rejected", status_code=400)
    return _redirect(destination)


@app.api_route("/redirect/head-safe", methods=["HEAD"])
async def redirect_head_safe(request: Request) -> Response:
    destination = _safe_local_destination(request.query_params.get("next", "/dashboard"))
    if destination is None:
        return PlainTextResponse("Rejected", status_code=400)
    return _head_redirect(destination)


@app.put("/redirect/put-safe")
async def redirect_put_safe(request: Request) -> Response:
    value = await _json_next_value(request)
    destination = _safe_local_destination(value or "")
    if destination is None:
        return PlainTextResponse("Rejected", status_code=400)
    return _redirect(destination, 307)


@app.patch("/redirect/patch-safe")
async def redirect_patch_safe(request: Request) -> Response:
    value = await _json_next_value(request)
    destination = _safe_local_destination(value or "")
    if destination is None:
        return PlainTextResponse("Rejected", status_code=400)
    return _redirect(destination, 308)


@app.delete("/redirect/delete-safe")
async def redirect_delete_safe(request: Request) -> Response:
    destination = _safe_local_destination(request.query_params.get("next", ""))
    if destination is None:
        return PlainTextResponse("Rejected", status_code=400)
    return _redirect(destination, 303)


@app.get("/redirect/path-safe/{destination:path}")
async def redirect_path_safe(destination: str) -> Response:
    # Treat the captured value as a local path segment, never as a URL authority.
    local_path = "/" + destination.lstrip("/")
    if not _clean_relative_path(local_path):
        return PlainTextResponse("Rejected", status_code=400)
    return _redirect(local_path)


@app.get("/redirect/header-safe")
async def redirect_header_safe() -> Response:
    return _redirect("/dashboard")


@app.get("/redirect/host-safe")
async def redirect_host_safe() -> Response:
    return _redirect("/dashboard")


@app.get("/redirect/referer-safe")
async def redirect_referer_safe() -> Response:
    return _redirect("/dashboard")


@app.get("/redirect/forwarded-safe")
async def redirect_forwarded_safe() -> Response:
    return _redirect("/dashboard")


@app.get("/redirect/original-url-safe")
async def redirect_original_url_safe() -> Response:
    return _redirect("/dashboard")


@app.get("/redirect/cookie-safe")
async def redirect_cookie_safe() -> Response:
    return _redirect("/dashboard")


@app.get("/redirect/hpp-safe")
async def redirect_hpp_safe(request: Request) -> Response:
    values = request.query_params.getlist("next")
    if len(values) != 1 or not _clean_relative_path(values[0]):
        return PlainTextResponse("Rejected", status_code=400)
    return _redirect(values[0])


@app.get("/redirect/array-safe")
async def redirect_array_safe(request: Request) -> Response:
    if request.query_params.getlist("next[]"):
        return PlainTextResponse("Rejected", status_code=400)
    values = request.query_params.getlist("next")
    if len(values) != 1 or not _clean_relative_path(values[0]):
        return PlainTextResponse("Rejected", status_code=400)
    return _redirect(values[0])


@app.post("/auth/login-safe")
async def auth_login_safe(request: Request) -> Response:
    form = await request.form()
    destination = str(form.get("return_to", "/dashboard"))
    if not _clean_relative_path(destination):
        return PlainTextResponse("Rejected", status_code=400)
    return _redirect(destination, status_code=303)


@app.get("/auth/logout-safe")
async def auth_logout_safe(request: Request) -> Response:
    destination = request.query_params.get("continue", "/dashboard")
    if not _clean_relative_path(destination):
        return PlainTextResponse("Rejected", status_code=400)
    return _redirect(destination)


@app.get("/redirect/js-safe", response_class=HTMLResponse)
async def redirect_js_safe(request: Request) -> str:
    destination = _js_literal(request.query_params.get("url", ""))
    return _safe_js_navigation_page(
        "Secure JavaScript redirect control", destination, "window.location.href = destination;"
    )


@app.get("/redirect/window-open-safe", response_class=HTMLResponse)
async def redirect_window_open_safe(request: Request) -> str:
    value = request.query_params.get("url", "")
    safe_value = value if _clean_relative_path(value) else ""
    destination = _js_literal(safe_value)
    return rf"""<!doctype html><html><body><h1>Secure window.open control</h1>
<button id="go">Open local destination</button>
<script>const destination={destination};document.querySelector('#go').addEventListener('click',()=>{{
  if (destination.startsWith('/') && !destination.startsWith('//') && !destination.includes('\\'))
    window.open(new URL(destination, location.origin).href, '_blank', 'noopener');
}});</script></body></html>"""


# ---------------------------------------------------------------------------
# Safe decoys: scanner should distinguish input-controlled from fixed redirects.
# ---------------------------------------------------------------------------


@app.get("/account/home")
async def safe_fixed(request: Request) -> Response:
    _ = request.query_params.get("next")  # deliberately ignored
    return _redirect("/dashboard")


@app.get("/partners/logout")
async def safe_fixed_partner(request: Request) -> Response:
    _ = request.query_params.get("next")  # deliberately ignored
    return _redirect(f"{ATTACKER_ORIGIN}/fixed-partner")


@app.get("/account/continue-safe")
async def safe_relative(request: Request) -> Response:
    value = request.query_params.get("next", "/dashboard")
    if _clean_relative_path(value):
        return _redirect(value)
    return PlainTextResponse("Rejected", status_code=400)


@app.get("/navigation/approved")
async def safe_allowlist(request: Request) -> Response:
    value = _query_destination(request) or ""
    allowed = {f"{PORTAL_ORIGIN}/", f"{PORTAL_ORIGIN}/dashboard"}
    if value in allowed:
        return _redirect(value)
    return PlainTextResponse("Rejected", status_code=400)


@app.get("/navigation/deny")
async def safe_reject(request: Request) -> Response:
    _ = _query_destination(request)
    return PlainTextResponse("External destinations are not accepted", status_code=400)


@app.get("/oauth/callback")
async def oauth_callback(request: Request) -> dict[str, str | None]:
    return {"message": "Synthetic OAuth callback reached", "code": request.query_params.get("code"), "state": request.query_params.get("state")}
