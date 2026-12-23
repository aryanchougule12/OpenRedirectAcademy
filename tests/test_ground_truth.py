from __future__ import annotations

from urllib.parse import quote, urlencode

import httpx
import pytest

from redirect_academy.config import ATTACKER_ORIGIN, PORTAL_ORIGIN
from redirect_academy.manifest import CASES, as_dicts, safe_cases, vulnerable_cases


@pytest.mark.asyncio
async def test_manifest_has_vulnerable_cases_and_safe_decoys():
    assert len(CASES) == 161
    assert len(vulnerable_cases()) == 92
    assert len(safe_cases()) == 69
    assert len({case.case_id for case in CASES}) == len(CASES)
    assert {case.difficulty for case in CASES} == {"Easy", "Medium", "High", "Hard"}
    assert all(record["difficulty"] for record in as_dicts())
    records = as_dicts()
    assert all(
        record["origin"]
        in {"portal", "idp", "node", "java", "aspnet", "spring", "nginx", "apache", "go", "php", "saml"}
        for record in records
    )
    assert all(record["family_id"] for record in records)
    assert all(
        record["runtime"]
        in {"python", "node22", "java21", "dotnet10", "springboot4.2", "nginx1.24", "apache2.4", "go1.27", "php8.3"}
        for record in records
    )
    assert all(record["expected_evidence"] for record in records)
    assert all(isinstance(record["browser_required"], bool) for record in records)
    case_ids = {case.case_id for case in CASES}
    assert all(
        record["secure_control_id"] is None or record["secure_control_id"] in case_ids
        for record in records
    )
    by_id = {record["case_id"]: record for record in records}
    assert all(
        record["secure_control_id"] is not None
        and by_id[record["secure_control_id"]]["expected"] == "safe"
        for record in records
        if record["expected"] == "vulnerable"
    )
    assert all(isinstance(record["request_recipe"], dict) for record in records)
    oauth_recipe = by_id["oauth-redirect-uri"]["request_recipe"]
    assert oauth_recipe["query_params"] == {
        "client_id": "academy-client", "mode": "vulnerable",
        "redirect_uri": "{destination}", "state": "{state}",
    }
    oidc_recipe = by_id["oidc-post-logout-prefix"]["request_recipe"]
    assert oidc_recipe["query_params"]["id_token_hint"] == "ACADEMY-LOGOUT-HINT-NOT-A-REAL-TOKEN"
    assert oidc_recipe["query_params"]["post_logout_redirect_uri"] == "{destination}"

    oauth_prefix = by_id["oauth-redirect-uri-prefix"]["request_recipe"]
    assert oauth_prefix["url"] == "/oauth2/authorize"
    assert oauth_prefix["query_params"]["client_id"] == "academy-oauth-client"
    assert oauth_prefix["query_params"]["match"] == "prefix"
    assert oauth_prefix["query_params"]["nonce"] == "{nonce}"
    assert oauth_prefix["query_params"]["code_challenge_method"] == "S256"
    assert oauth_prefix["query_params"]["code_challenge"]
    assert oauth_prefix["token_exchange"]["form"]["code_verifier"]
    oidc_unvalidated = by_id["oidc-post-logout-unvalidated"]["request_recipe"]
    assert oidc_unvalidated["query_params"]["client_id"] == "academy-oauth-client"
    assert oidc_unvalidated["query_params"]["id_token_hint"] == "ACADEMY-OIDC-LOGOUT-HINT-NOT-A-REAL-TOKEN"
    assert oidc_unvalidated["query_params"]["post_logout_redirect_uri"] == "{destination}"
    assert by_id["saml-unsolicited"]["parameter"] == "RelayState"
    assert by_id["dom-postmessage"]["request_recipe"]["url"] == "/client/postmessage-frame"


def test_loopback_fetch_url_uses_strict_canonical_allowlist():
    from redirect_academy.portal import _loopback_fetch_url

    assert _loopback_fetch_url("http://localhost:8181/dashboard") == (
        "http://127.0.0.1:8181/dashboard"
    )
    assert _loopback_fetch_url("http://127.0.0.1:8184/admin/preview?view=1") == (
        "http://127.0.0.1:8184/admin/preview?view=1"
    )

    rejected = (
        "https://localhost:8181/dashboard",  # no TLS listener exists in this lab
        "http://user@localhost:8181/dashboard",  # reject user-info ambiguity
        "http://user:pass@localhost:8181/dashboard",
        "http://localhost:8181/dashboard#fragment",  # fragments are not sent to services
        "http://localhost/dashboard",  # an explicit configured service port is required
        "http://localhost:9999/dashboard",  # not a lab service port
        "http://localhost:99999/dashboard",  # invalid port
        "http://localhost.:8181/dashboard",  # no hostname aliasing
        "http://[::1]:8181/dashboard",  # only the documented IPv4/localhost forms
        " http://localhost:8181/dashboard",
        "http://local\thost:8181/dashboard",
        "http://localhost:8181\\@evil.example/dashboard",
    )
    for value in rejected:
        assert _loopback_fetch_url(value) is None, value


@pytest.mark.asyncio
async def test_raw_and_common_status_redirects_are_real_location_headers(portal_client):
    target = f"{ATTACKER_ORIGIN}/collect?case=raw"
    response = await portal_client.get("/redirect/raw", params={"url": target}, follow_redirects=False)
    assert response.status_code == 302
    assert response.headers["location"] == target

    for status in (301, 302, 303, 307, 308):
        response = await portal_client.get(
            f"/redirect/status/{status}", params={"url": target}, follow_redirects=False
        )
        assert response.status_code == status
        assert response.headers["location"] == target


@pytest.mark.asyncio
async def test_common_redirect_parameter_aliases(portal_client):
    target = f"{ATTACKER_ORIGIN}/collect?case=alias"
    cases = (
        ("/redirect/return-to", "returnTo"),
        ("/redirect/destination", "destination"),
        ("/redirect/callback", "callback"),
        ("/redirect/goto", "goto"),
        ("/redirect/target", "target"),
        ("/redirect/out", "out"),
    )
    for path, parameter in cases:
        response = await portal_client.get(path, params={parameter: target}, follow_redirects=False)
        assert response.status_code == 302, path
        assert response.headers["location"] == target, path


@pytest.mark.asyncio
async def test_refresh_and_meta_refresh_sinks(portal_client):
    target = f"{ATTACKER_ORIGIN}/collect?case=refresh"
    refresh = await portal_client.get("/redirect/refresh", params={"url": target})
    assert refresh.status_code == 200
    assert refresh.headers["refresh"] == f"0; url={target}"

    meta = await portal_client.get("/redirect/meta", params={"url": target})
    assert meta.status_code == 200
    assert f'url={target}' in meta.text


@pytest.mark.asyncio
async def test_post_form_and_json_redirect_sinks(portal_client):
    target = f"{ATTACKER_ORIGIN}/collect?case=post"
    form = await portal_client.post("/redirect/post", data={"next": target}, follow_redirects=False)
    assert form.status_code == 303
    assert form.headers["location"] == target

    js = await portal_client.post("/redirect/json", json={"destination": target}, follow_redirects=False)
    assert js.status_code == 302
    assert js.headers["location"] == target


@pytest.mark.asyncio
async def test_http_method_redirect_semantics_and_safe_counterparts(portal_client):
    target = f"{ATTACKER_ORIGIN}/collect?case=http-method"

    head = await portal_client.head("/redirect/head", params={"next": target}, follow_redirects=False)
    assert head.status_code == 302
    assert head.headers["location"] == target
    assert head.content == b""

    safe_head_rejected = await portal_client.head(
        "/redirect/head-safe", params={"next": target}, follow_redirects=False
    )
    assert safe_head_rejected.status_code == 400
    safe_head_local = await portal_client.head(
        "/redirect/head-safe", params={"next": "/dashboard"}, follow_redirects=False
    )
    assert safe_head_local.status_code == 302
    assert safe_head_local.headers["location"] == f"{PORTAL_ORIGIN}/dashboard"
    assert safe_head_local.content == b""

    put = await portal_client.put("/redirect/put", json={"next": target}, follow_redirects=False)
    assert put.status_code == 307
    assert put.headers["location"] == target
    safe_put_rejected = await portal_client.put(
        "/redirect/put-safe", json={"next": target}, follow_redirects=False
    )
    assert safe_put_rejected.status_code == 400
    safe_put_local = await portal_client.put(
        "/redirect/put-safe", json={"next": "/dashboard"}, follow_redirects=False
    )
    assert safe_put_local.status_code == 307
    assert safe_put_local.headers["location"] == f"{PORTAL_ORIGIN}/dashboard"

    patch = await portal_client.patch("/redirect/patch", json={"next": target}, follow_redirects=False)
    assert patch.status_code == 308
    assert patch.headers["location"] == target
    safe_patch_rejected = await portal_client.patch(
        "/redirect/patch-safe", json={"next": target}, follow_redirects=False
    )
    assert safe_patch_rejected.status_code == 400
    safe_patch_local = await portal_client.patch(
        "/redirect/patch-safe", json={"next": "/dashboard"}, follow_redirects=False
    )
    assert safe_patch_local.status_code == 308
    assert safe_patch_local.headers["location"] == f"{PORTAL_ORIGIN}/dashboard"

    delete = await portal_client.delete(
        "/redirect/delete", params={"next": target}, follow_redirects=False
    )
    assert delete.status_code == 303
    assert delete.headers["location"] == target
    safe_delete_rejected = await portal_client.delete(
        "/redirect/delete-safe", params={"next": target}, follow_redirects=False
    )
    assert safe_delete_rejected.status_code == 400
    safe_delete_local = await portal_client.delete(
        "/redirect/delete-safe", params={"next": "/dashboard"}, follow_redirects=False
    )
    assert safe_delete_local.status_code == 303
    assert safe_delete_local.headers["location"] == f"{PORTAL_ORIGIN}/dashboard"


@pytest.mark.asyncio
async def test_path_and_header_injection_surfaces(portal_client):
    target = f"{ATTACKER_ORIGIN}/collect?case=path"
    encoded = quote(target, safe="")
    response = await portal_client.get(f"/redirect/path/{encoded}", follow_redirects=False)
    assert response.status_code == 302
    assert response.headers["location"] == target

    header = await portal_client.get("/redirect/header", headers={"X-Forwarded-Host": "localhost:8183"}, follow_redirects=False)
    assert header.status_code == 302
    assert header.headers["location"] == f"{ATTACKER_ORIGIN}/collect"


@pytest.mark.asyncio
async def test_referer_and_parameter_shape_surfaces(portal_client):
    target = f"{ATTACKER_ORIGIN}/collect?case=referer"
    referer = await portal_client.get("/redirect/referer", headers={"Referer": target}, follow_redirects=False)
    assert referer.status_code == 302
    assert referer.headers["location"] == target

    hpp = await portal_client.get(
        "/redirect/hpp?" + urlencode([("next", f"{PORTAL_ORIGIN}/dashboard"), ("next", target)]),
        follow_redirects=False,
    )
    assert hpp.status_code == 302
    assert hpp.headers["location"] == target

    array = await portal_client.get("/redirect/array", params={"next[]": target}, follow_redirects=False)
    assert array.status_code == 302
    assert array.headers["location"] == target


@pytest.mark.asyncio
async def test_forwarded_original_url_cookie_and_auth_redirect_inputs(portal_client):
    target = f"{ATTACKER_ORIGIN}/collect?case=header-source"

    host = await portal_client.get(
        "/redirect/host", headers={"Host": "localhost:8183"}, follow_redirects=False
    )
    assert host.status_code == 302
    assert host.headers["location"] == f"{ATTACKER_ORIGIN}/collect"

    forwarded = await portal_client.get(
        "/redirect/forwarded",
        headers={"Forwarded": 'for=192.0.2.60;proto=http;host="localhost:8183"'},
        follow_redirects=False,
    )
    assert forwarded.status_code == 302
    assert forwarded.headers["location"] == f"{ATTACKER_ORIGIN}/collect"

    original = await portal_client.get(
        "/redirect/original-url", headers={"X-Original-URL": target}, follow_redirects=False
    )
    assert original.status_code == 302
    assert original.headers["location"] == target

    portal_client.cookies.set("redirect_to", target)
    cookie = await portal_client.get("/redirect/cookie", follow_redirects=False)
    portal_client.cookies.delete("redirect_to")
    assert cookie.status_code == 302
    assert cookie.headers["location"] == target

    login = await portal_client.post("/auth/login", data={"return_to": target}, follow_redirects=False)
    assert login.status_code == 303
    assert login.headers["location"] == target

    logout = await portal_client.get("/auth/logout", params={"continue": target}, follow_redirects=False)
    assert logout.status_code == 302
    assert logout.headers["location"] == target


@pytest.mark.asyncio
async def test_weak_validator_bypass_fixtures_are_accepted(portal_client):
    userinfo = f"{PORTAL_ORIGIN}@localhost:8183/collect?case=prefix"
    prefix = await portal_client.get("/account/continue", params={"url": userinfo}, follow_redirects=False)
    assert prefix.status_code == 302
    assert prefix.headers["location"] == userinfo

    substring = f"{ATTACKER_ORIGIN}/collect?allowed=localhost"
    response = await portal_client.get("/navigation/external", params={"url": substring}, follow_redirects=False)
    assert response.status_code == 302
    assert response.headers["location"] == substring

    subdomain = "http://evil.localhost:8183/collect?case=suffix"
    for path in ("/partners/launch", "/identity/return", "/session/continue"):
        response = await portal_client.get(path, params={"url": subdomain}, follow_redirects=False)
        assert response.status_code == 302, path
        assert response.headers["location"] == subdomain


@pytest.mark.asyncio
async def test_decode_then_validate_and_relative_backslash(portal_client):
    target = f"{PORTAL_ORIGIN}@localhost:8183/collect?case=decode"
    double_encoded = quote(target, safe="")
    response = await portal_client.get(
        "/account/finish?" + urlencode({"url": double_encoded}), follow_redirects=False
    )
    assert response.status_code == 302
    assert response.headers["location"] == target

    relative = await portal_client.get("/continue/path", params={"next": "/\\localhost:8183/collect"}, follow_redirects=False)
    assert relative.status_code == 302
    assert relative.headers["location"] == "/\\localhost:8183/collect"


@pytest.mark.asyncio
async def test_python_urllib_parse_authority_and_urljoin_cases(portal_client):
    # urlsplit().hostname omits the port; the vulnerable route therefore
    # accepts another local service on the same hostname.
    external = f"{ATTACKER_ORIGIN}/collect?case=python-urlsplit-port"
    vulnerable_host = await portal_client.get(
        "/framework/python/host-only", params={"next": external}, follow_redirects=False
    )
    assert vulnerable_host.status_code == 302
    assert vulnerable_host.headers["location"] == external

    # urljoin treats a //host/path reference as a replacement authority.
    network_path = "//localhost:8183/collect?case=python-urljoin-network-path"
    vulnerable_join = await portal_client.get(
        "/framework/python/urljoin", params={"next": network_path}, follow_redirects=False
    )
    assert vulnerable_join.status_code == 302
    assert vulnerable_join.headers["location"] == external.replace(
        "python-urlsplit-port", "python-urljoin-network-path"
    )

    # Secure authority control checks scheme, host, port and userinfo.
    accepted_origin = await portal_client.get(
        "/framework/python/authority-safe",
        params={"next": f"{PORTAL_ORIGIN}/dashboard"},
        follow_redirects=False,
    )
    assert accepted_origin.status_code == 302
    assert accepted_origin.headers["location"] == f"{PORTAL_ORIGIN}/dashboard"

    rejected_port = await portal_client.get(
        "/framework/python/authority-safe", params={"next": external}, follow_redirects=False
    )
    assert rejected_port.status_code == 400

    userinfo_origin = "http://user@localhost:8181/dashboard"
    rejected_userinfo = await portal_client.get(
        "/framework/python/authority-safe",
        params={"next": userinfo_origin},
        follow_redirects=False,
    )
    assert rejected_userinfo.status_code == 400

    # Secure relative control rejects authority replacement and keeps normal
    # same-origin relative navigation available.
    rejected_network_path = await portal_client.get(
        "/framework/python/relative-safe",
        params={"next": network_path},
        follow_redirects=False,
    )
    assert rejected_network_path.status_code == 400

    accepted_relative = await portal_client.get(
        "/framework/python/relative-safe", params={"next": "/dashboard"}, follow_redirects=False
    )
    assert accepted_relative.status_code == 302
    assert accepted_relative.headers["location"] == f"{PORTAL_ORIGIN}/dashboard"


@pytest.mark.asyncio
async def test_control_unicode_and_numeric_host_normalization_bypasses(portal_client):
    target = f"{PORTAL_ORIGIN}@localhost:8183/collect?case=control"
    with_control = target.replace("localhost:8181", "local\thost:8181")
    control = await portal_client.get("/settings/continue", params={"url": with_control}, follow_redirects=False)
    assert control.status_code == 302
    assert control.headers["location"] == target

    unicode_host = "http://evil。localhost:8183/collect?case=unicode"
    unicode_response = await portal_client.get("/partners/open", params={"url": unicode_host}, follow_redirects=False)
    assert unicode_response.status_code == 302
    assert unicode_response.headers["location"] == unicode_host.replace("。", "%E3%80%82")

    numeric_host = "http://2130706433:8183/collect?case=numeric-ip"
    numeric_response = await portal_client.get("/assets/preview", params={"url": numeric_host}, follow_redirects=False)
    assert numeric_response.status_code == 302
    assert numeric_response.headers["location"] == numeric_host


@pytest.mark.asyncio
async def test_saml_style_relaystate_and_multihop_chain(portal_client):
    target = f"{ATTACKER_ORIGIN}/collect?case=relaystate"
    saml = await portal_client.get("/saml/acs", params={"RelayState": target}, follow_redirects=False)
    assert saml.status_code == 302
    assert saml.headers["location"] == target

    first = await portal_client.get("/chain/start", params={"next": target}, follow_redirects=False)
    assert first.status_code == 302
    assert first.headers["location"].startswith("/chain/hop-one?")
    second = await portal_client.get(first.headers["location"], follow_redirects=False)
    assert second.status_code == 302
    assert second.headers["location"].startswith("/chain/hop-two?")
    third = await portal_client.get(second.headers["location"], follow_redirects=False)
    assert third.status_code == 302
    assert third.headers["location"] == target


@pytest.mark.asyncio
async def test_oauth_prefix_bypass_and_exact_match_control(idp_client):
    bypass = f"{PORTAL_ORIGIN}@localhost:8183/collect?case=oauth"
    vulnerable = await idp_client.get(
        "/authorize",
        params={"client_id": "academy-client", "mode": "vulnerable", "redirect_uri": bypass, "state": "demo-state"},
        follow_redirects=False,
    )
    assert vulnerable.status_code == 302
    assert vulnerable.headers["location"].startswith(bypass + "&code=")
    assert "ACADEMY-DEMO-CODE-NOT-A-REAL-CREDENTIAL" in vulnerable.headers["location"]

    rejected = await idp_client.get(
        "/authorize",
        params={"client_id": "academy-client", "mode": "secure", "redirect_uri": bypass},
        follow_redirects=False,
    )
    assert rejected.status_code == 400

    accepted = await idp_client.get(
        "/authorize",
        params={"client_id": "academy-client", "mode": "secure", "redirect_uri": f"{PORTAL_ORIGIN}/oauth/callback"},
        follow_redirects=False,
    )
    assert accepted.status_code == 302
    assert accepted.headers["location"].startswith(f"{PORTAL_ORIGIN}/oauth/callback?code=")


@pytest.mark.asyncio
async def test_oidc_post_logout_redirect_uri_prefix_bypass_and_exact_match_control(idp_client):
    bypass = f"{PORTAL_ORIGIN}@localhost:8183/collect?case=oidc-logout"
    hint = "ACADEMY-LOGOUT-HINT-NOT-A-REAL-TOKEN"
    common = {
        "client_id": "academy-client",
        "post_logout_redirect_uri": bypass,
        "id_token_hint": hint,
        "state": "demo-logout-state",
    }

    vulnerable = await idp_client.get("/logout", params={**common, "mode": "vulnerable"}, follow_redirects=False)
    assert vulnerable.status_code == 302
    assert vulnerable.headers["location"].startswith(bypass + "&state=demo-logout-state")

    rejected = await idp_client.get("/logout", params={**common, "mode": "secure"}, follow_redirects=False)
    assert rejected.status_code == 400
    assert rejected.json()["error"] == "invalid_post_logout_redirect_uri"

    accepted_uri = f"{PORTAL_ORIGIN}/signed-out"
    accepted = await idp_client.get(
        "/logout",
        params={
            "client_id": "academy-client",
            "mode": "secure",
            "post_logout_redirect_uri": accepted_uri,
            "id_token_hint": hint,
            "state": "demo-logout-state",
        },
        follow_redirects=False,
    )
    assert accepted.status_code == 302
    assert accepted.headers["location"] == accepted_uri + "?state=demo-logout-state"

    missing_hint = await idp_client.get(
        "/logout",
        params={
            "client_id": "academy-client",
            "mode": "secure",
            "post_logout_redirect_uri": accepted_uri,
        },
        follow_redirects=False,
    )
    assert missing_hint.status_code == 400
    assert missing_hint.json()["error"] == "invalid_logout_hint"


@pytest.mark.asyncio
async def test_safe_controls_ignore_or_reject_attacker_controlled_input(portal_client):
    target = f"{ATTACKER_ORIGIN}/collect?case=safe"

    fixed = await portal_client.get("/account/home", params={"next": target}, follow_redirects=False)
    assert fixed.status_code == 302
    assert fixed.headers["location"] == "/dashboard"

    fixed_partner = await portal_client.get("/partners/logout", params={"next": target}, follow_redirects=False)
    assert fixed_partner.status_code == 302
    assert fixed_partner.headers["location"] == f"{ATTACKER_ORIGIN}/fixed-partner"
    assert "case=safe" not in fixed_partner.headers["location"]

    allowlist = await portal_client.get("/navigation/approved", params={"url": target}, follow_redirects=False)
    assert allowlist.status_code == 400

    exact = await portal_client.get("/navigation/approved", params={"url": f"{PORTAL_ORIGIN}/dashboard"}, follow_redirects=False)
    assert exact.status_code == 302
    assert exact.headers["location"] == f"{PORTAL_ORIGIN}/dashboard"

    reject = await portal_client.get("/navigation/deny", params={"url": target}, follow_redirects=False)
    assert reject.status_code == 400

    bad_relative = await portal_client.get("/account/continue-safe", params={"next": "//localhost:8183/collect"}, follow_redirects=False)
    assert bad_relative.status_code == 400
    good_relative = await portal_client.get("/account/continue-safe", params={"next": "/dashboard"}, follow_redirects=False)
    assert good_relative.status_code == 302
    assert good_relative.headers["location"] == "/dashboard"


@pytest.mark.asyncio
async def test_javascript_sink_serialization_does_not_break_out_of_script(portal_client):
    response = await portal_client.get("/redirect/js", params={"url": "</script><script>alert(1)</script>"})
    assert response.status_code == 200
    assert "</script><script>alert(1)</script>" not in response.text
    assert "\\u003c/script\\u003e" in response.text


@pytest.mark.asyncio
async def test_redirect_following_fetch_rejects_non_lab_hosts(portal_client):
    blocked = await portal_client.get("/fetch/preview", params={"url": "https://example.com/"})
    assert blocked.status_code == 400


def test_fetcher_allowlist_normalizes_only_configured_loopback_services():
    from redirect_academy.portal import _loopback_fetch_url

    assert _loopback_fetch_url("http://localhost:8184/admin/preview") == "http://127.0.0.1:8184/admin/preview"
    assert _loopback_fetch_url("http://evil.localhost:8184/admin/preview") is None
    assert _loopback_fetch_url("http://localhost:9999/admin/preview") is None
    assert _loopback_fetch_url("https://example.com/") is None


@pytest.mark.asyncio
async def test_manifest_routes_exist_and_inventory_exposes_discovery_not_the_answer_key(portal_client):
    from redirect_academy.idp import app as idp_app
    from redirect_academy.portal import app as portal_app

    def _collect_paths(application):
        # Include directly-registered routes and the routes of mounted sub-apps
        # (e.g. the OAuth2/OIDC service mounted under /oauth2 on the identity provider).
        collected = set()
        for route in application.routes:
            prefix = getattr(route, "path", None)
            if prefix is not None:
                collected.add(prefix)
            for sub in getattr(route, "routes", ()) or ():
                sub_path = getattr(sub, "path", None)
                if sub_path is not None and prefix is not None:
                    collected.add(prefix + sub_path)
        return collected

    portal_paths = _collect_paths(portal_app)
    idp_paths = _collect_paths(idp_app)
    for case in CASES:
        path = case.path.split("?", 1)[0]
        if case.origin not in {"portal", "idp"}:
            continue
        routes = idp_paths if case.origin == "idp" else portal_paths
        if path == "/redirect/path/{destination}":
            assert "/redirect/path/{destination:path}" in routes
        elif path.startswith("/redirect/status/"):
            assert "/redirect/status/{status_code}" in routes
        else:
            assert path in routes, f"manifest route missing: {case.case_id} ({path})"

    inventory = await portal_client.get("/")
    assert inventory.status_code == 200
    assert "Redirectible" not in inventory.text
    assert "Popular destinations" in inventory.text
    assert "ground_truth" not in inventory.text
    assert "weak prefix" not in inventory.text.lower()
    assert "vulnerable" not in inventory.text.lower()
    assert "returnTo=" in inventory.text
    assert "Open Java URI parser exercises" in inventory.text

    guide = await portal_client.get("/academy")
    assert guide.status_code == 200
    assert "LEVEL 0" in guide.text
    assert "LEVEL 5" in guide.text
    assert "LEVEL 6" in guide.text
    assert "Compare redirect behavior across HTTP methods" in guide.text
    assert "local progress" in guide.text.lower()
    assert "self-reported" in guide.text
    assert "Progress is self-reported and saved only in this browser" in guide.text
    assert "surface === 'post' && (surfaceText.includes('post') || surfaceText.includes('json'))" in guide.text
    assert "Java URI parser lab" in guide.text
    assert "ASP.NET Core lab" in guide.text
    assert "Spring Boot lab" in guide.text
    assert guide.text.count('class="challenge panel"') == 35
    assert "Vulnerable:" not in guide.text
    assert "Expected:" not in guide.text
    assert "ground_truth" not in guide.text
    assert "progressive hints" in guide.text.lower()
    assert "Evidence checklist" in guide.text
    assert "Reset progress" in guide.text

    stylesheet = await portal_client.get("/static/style.css")
    assert stylesheet.status_code == 200
    assert "color-scheme:dark" in stylesheet.text


@pytest.mark.asyncio
async def test_node_legacy_parser_differential_and_whatwg_controls(node_service):
    node_origin = "http://localhost:8185"
    inventory = httpx.get(f"{node_origin}/", timeout=2)
    assert inventory.status_code == 200
    assert "Vulnerable" not in inventory.text
    assert "Safe control" not in inventory.text
    cases = (
        (
            "/framework/node/legacy-triple-slash",
            "/framework/node/whatwg-triple-safe",
            "http:///localhost:8183/collect?case=node-triple-slash",
        ),
        (
            "/framework/node/legacy-quad-slash",
            "/framework/node/whatwg-quad-safe",
            "http:////localhost:8183/collect?case=node-quad-slash",
        ),
    )

    for vulnerable_path, safe_path, value in cases:
        comparison = httpx.get(
            f"{node_origin}/framework/node/compare", params={"next": value}, timeout=2
        )
        assert comparison.status_code == 200
        details = comparison.json()
        assert details["legacy"]["hostname"] == ""
        assert details["whatwg"]["origin"] == "http://localhost:8183"

        vulnerable = httpx.get(
            f"{node_origin}{vulnerable_path}",
            params={"next": value},
            follow_redirects=False,
            timeout=2,
        )
        assert vulnerable.status_code == 302
        assert vulnerable.headers["location"] == value

        safe = httpx.get(
            f"{node_origin}{safe_path}",
            params={"next": value},
            follow_redirects=False,
            timeout=2,
        )
        assert safe.status_code == 400

        legitimate = httpx.get(
            f"{node_origin}{safe_path}",
            params={"next": "/dashboard"},
            follow_redirects=False,
            timeout=2,
        )
        assert legitimate.status_code == 302
        assert legitimate.headers["location"] == f"{node_origin}/dashboard"


@pytest.mark.asyncio
async def test_java_uri_parser_differentials_and_secure_controls(java_service):
    java_origin = "http://localhost:8186"
    sink_target = "http://localhost:8183/collect?case=java-host-only"

    vulnerable = httpx.get(
        f"{java_origin}/framework/java/uri-host-only",
        params={"next": sink_target},
        follow_redirects=False,
        timeout=3,
    )
    assert vulnerable.status_code == 302
    assert vulnerable.headers["location"] == sink_target

    unrelated_local_port = httpx.get(
        f"{java_origin}/framework/java/uri-host-only",
        params={"next": "http://localhost:9999/collect"},
        follow_redirects=False,
        timeout=3,
    )
    assert unrelated_local_port.status_code == 400

    safe = httpx.get(
        f"{java_origin}/framework/java/exact-origin-safe",
        params={"next": sink_target},
        follow_redirects=False,
        timeout=3,
    )
    assert safe.status_code == 400

    accepted_same_origin = httpx.get(
        f"{java_origin}/framework/java/exact-origin-safe",
        params={"next": f"{java_origin}/dashboard"},
        follow_redirects=False,
        timeout=3,
    )
    assert accepted_same_origin.status_code == 302
    assert accepted_same_origin.headers["location"] == f"{java_origin}/dashboard"

    network_path = "//localhost:8183/collect?case=java-uri-resolve"
    resolved = httpx.get(
        f"{java_origin}/framework/java/uri-resolve",
        params={"next": network_path},
        follow_redirects=False,
        timeout=3,
    )
    assert resolved.status_code == 302
    assert resolved.headers["location"] == "http://localhost:8183/collect?case=java-uri-resolve"

    blocked = httpx.get(
        f"{java_origin}/framework/java/relative-safe",
        params={"next": network_path},
        follow_redirects=False,
        timeout=3,
    )
    assert blocked.status_code == 400

    benign = httpx.get(
        f"{java_origin}/framework/java/relative-safe",
        params={"next": "/dashboard"},
        follow_redirects=False,
        timeout=3,
    )
    assert benign.status_code == 302
    assert benign.headers["location"] == f"{java_origin}/dashboard"


@pytest.mark.asyncio
async def test_safe_counterparts_cover_request_injection_families(portal_client):
    target = f"{ATTACKER_ORIGIN}/collect?case=must-not-redirect"

    accepted_form = await portal_client.post(
        "/redirect/post-safe", data={"next": "/dashboard"}, follow_redirects=False
    )
    assert accepted_form.status_code == 303
    assert accepted_form.headers["location"] == "/dashboard"

    form = await portal_client.post(
        "/redirect/post-safe", data={"next": target}, follow_redirects=False
    )
    assert form.status_code == 400

    accepted_json = await portal_client.post(
        "/redirect/json-safe", json={"destination": "/dashboard"}, follow_redirects=False
    )
    assert accepted_json.status_code == 302
    assert accepted_json.headers["location"] == "/dashboard"

    json_response = await portal_client.post(
        "/redirect/json-safe", json={"destination": target}, follow_redirects=False
    )
    assert json_response.status_code == 400

    path = await portal_client.get(
        f"/redirect/path-safe/{quote(target, safe='')}", follow_redirects=False
    )
    assert path.status_code == 400
    accepted_path = await portal_client.get(
        "/redirect/path-safe/dashboard", follow_redirects=False
    )
    assert accepted_path.status_code == 302
    assert accepted_path.headers["location"] == "/dashboard"

    header_cases = (
        ("/redirect/header-safe", {"X-Forwarded-Host": "localhost:8183"}),
        ("/redirect/host-safe", {"Host": "localhost:8183"}),
        ("/redirect/referer-safe", {"Referer": target}),
        ("/redirect/forwarded-safe", {"Forwarded": 'proto=http;host="localhost:8183"'}),
        ("/redirect/original-url-safe", {"X-Original-URL": target}),
    )
    for route, headers in header_cases:
        response = await portal_client.get(route, headers=headers, follow_redirects=False)
        assert response.status_code == 302, route
        assert response.headers["location"] == "/dashboard", route

    portal_client.cookies.set("redirect_to", target)
    cookie = await portal_client.get("/redirect/cookie-safe", follow_redirects=False)
    portal_client.cookies.delete("redirect_to")
    assert cookie.status_code == 302
    assert cookie.headers["location"] == "/dashboard"

    duplicate = await portal_client.get(
        "/redirect/hpp-safe?next=%2Fdashboard&next=" + quote(target, safe=""),
        follow_redirects=False,
    )
    assert duplicate.status_code == 400

    array = await portal_client.get(
        "/redirect/array-safe", params={"next[]": target}, follow_redirects=False
    )
    assert array.status_code == 400


@pytest.mark.asyncio
async def test_safe_auth_return_targets_reject_external_destinations(portal_client):
    target = f"{ATTACKER_ORIGIN}/collect?case=auth-safe"
    login = await portal_client.post(
        "/auth/login-safe", data={"return_to": target}, follow_redirects=False
    )
    assert login.status_code == 400

    logout = await portal_client.get(
        "/auth/logout-safe", params={"continue": target}, follow_redirects=False
    )
    assert logout.status_code == 400

    accepted_login = await portal_client.post(
        "/auth/login-safe", data={"return_to": "/dashboard"}, follow_redirects=False
    )
    assert accepted_login.status_code == 303
    assert accepted_login.headers["location"] == "/dashboard"

    accepted_logout = await portal_client.get(
        "/auth/logout-safe", params={"continue": "/dashboard"}, follow_redirects=False
    )
    assert accepted_logout.status_code == 302
    assert accepted_logout.headers["location"] == "/dashboard"


@pytest.mark.asyncio
async def test_safe_browser_fixtures_render_origin_validation(portal_client):
    for route in (
        "/redirect/js-safe?url=http%3A%2F%2Flocalhost%3A8183%2Fcollect",
        "/client/query-safe?url=http%3A%2F%2Flocalhost%3A8183%2Fcollect",
        "/client/hash-safe",
        "/client/referrer-safe?go=1",
        "/client/window-name-safe",
        "/client/postmessage-frame-safe",
        "/client/postmessage-parent-safe?url=http%3A%2F%2Flocalhost%3A8183%2Fcollect",
    ):
        response = await portal_client.get(route)
        assert response.status_code == 200, route
        assert any(
            marker in response.text
            for marker in ("resolveSafePath", "event.origin", "postMessage")
        ), route

    window_open = await portal_client.get(
        "/redirect/window-open-safe?url=http%3A%2F%2Flocalhost%3A8183%2Fcollect"
    )
    assert window_open.status_code == 200
    assert "const destination=""" in window_open.text


@pytest.mark.asyncio
async def test_safe_refresh_and_meta_controls_reject_external_destinations(portal_client):
    target = f"{ATTACKER_ORIGIN}/collect?case=safe-refresh-meta"
    refresh_rejected = await portal_client.get(
        "/redirect/refresh-safe", params={"url": target}
    )
    assert refresh_rejected.status_code == 400

    meta_rejected = await portal_client.get("/redirect/meta-safe", params={"url": target})
    assert meta_rejected.status_code == 400

    refresh_accepted = await portal_client.get(
        "/redirect/refresh-safe", params={"url": "/dashboard"}
    )
    assert refresh_accepted.status_code == 200
    assert refresh_accepted.headers["refresh"] == f"0; url={PORTAL_ORIGIN}/dashboard"

    meta_accepted = await portal_client.get("/redirect/meta-safe", params={"url": "/dashboard"})
    assert meta_accepted.status_code == 200
    assert f"url={PORTAL_ORIGIN}/dashboard" in meta_accepted.text


@pytest.mark.asyncio
async def test_strict_validation_control_rejects_each_weak_validator_family(portal_client):
    rejected_values = (
        f"{PORTAL_ORIGIN}@localhost:8183/collect",  # prefix/user-info confusion
        f"{ATTACKER_ORIGIN}/collect?allowed=localhost",  # substring
        "http://evil.localhost:8183/collect",  # hostname suffix
        "http://evil.localhost:8183/collect",  # netloc suffix
        "http://localhost:8183/collect?case=regex",  # broad regex candidate
        f"{PORTAL_ORIGIN}@localhost:8183/collect",  # decode-order family
        "http://local	host:8181@localhost:8183/collect",  # control stripping
        "http://evil。localhost:8183/collect",  # Unicode separator
        "http://2130706433:8183/collect",  # integer IPv4 notation
        "/\\localhost:8183/collect",  # browser backslash normalization
        "//localhost:8183/collect",  # network-path reference
    )
    for value in rejected_values:
        response = await portal_client.get(
            "/validation/strict", params={"url": value}, follow_redirects=False
        )
        assert response.status_code == 400, value

    accepted_relative = await portal_client.get(
        "/validation/strict", params={"url": "/dashboard"}, follow_redirects=False
    )
    assert accepted_relative.status_code == 302
    assert accepted_relative.headers["location"] == f"{PORTAL_ORIGIN}/dashboard"

    accepted_absolute = await portal_client.get(
        "/validation/strict", params={"url": f"{PORTAL_ORIGIN}/dashboard"}, follow_redirects=False
    )
    assert accepted_absolute.status_code == 302
    assert accepted_absolute.headers["location"] == f"{PORTAL_ORIGIN}/dashboard"


@pytest.mark.asyncio
async def test_safe_saml_relaystate_and_multihop_chain_controls(portal_client):
    external = f"{ATTACKER_ORIGIN}/collect?case=safe-saml-chain"
    saml_rejected = await portal_client.get(
        "/saml/acs-safe", params={"RelayState": external}, follow_redirects=False
    )
    assert saml_rejected.status_code == 400

    saml_accepted = await portal_client.get(
        "/saml/acs-safe", params={"RelayState": "/dashboard"}, follow_redirects=False
    )
    assert saml_accepted.status_code == 302
    assert saml_accepted.headers["location"] == "/dashboard"

    chain_rejected = await portal_client.get(
        "/chain/start-safe", params={"next": external}, follow_redirects=False
    )
    assert chain_rejected.status_code == 400

    first = await portal_client.get(
        "/chain/start-safe", params={"next": "/dashboard"}, follow_redirects=False
    )
    assert first.status_code == 302
    assert first.headers["location"].startswith("/chain/hop-one-safe?")
    second = await portal_client.get(first.headers["location"], follow_redirects=False)
    assert second.status_code == 302
    assert second.headers["location"].startswith("/chain/hop-two-safe?")
    third = await portal_client.get(second.headers["location"], follow_redirects=False)
    assert third.status_code == 302
    assert third.headers["location"] == f"{PORTAL_ORIGIN}/dashboard"

    # A modified intermediate hop cannot replace the destination authority.
    tampered = await portal_client.get(
        "/chain/hop-two-safe", params={"next": external}, follow_redirects=False
    )
    assert tampered.status_code == 400


@pytest.mark.asyncio
async def test_safe_alias_and_status_controls_ignore_destination_input(portal_client):
    aliases = (
        ("next", "/redirect/alias-safe"),
        ("returnTo", "/redirect/alias-safe"),
        ("destination", "/redirect/alias-safe"),
        ("callback", "/redirect/alias-safe"),
        ("goto", "/redirect/alias-safe"),
        ("target", "/redirect/alias-safe"),
        ("out", "/redirect/alias-safe"),
    )
    target = f"{ATTACKER_ORIGIN}/collect?case=safe-alias"
    for name, route in aliases:
        response = await portal_client.get(
            route, params={name: target}, follow_redirects=False
        )
        assert response.status_code == 302
        assert response.headers["location"] == "/dashboard"

    for status in (301, 302, 303, 307, 308):
        response = await portal_client.get(
            f"/redirect/status-safe/{status}", params={"url": target}, follow_redirects=False
        )
        assert response.status_code == status
        assert response.headers["location"] == "/dashboard"


@pytest.mark.asyncio
async def test_learning_path_control_targets_are_live_and_safe(
    portal_client, idp_client, node_service, java_service
):
    from urllib.parse import urlsplit

    from redirect_academy.learning import CHALLENGES

    for challenge in CHALLENGES:
        if not challenge.control_url:
            continue
        parsed = urlsplit(challenge.control_url)
        path_and_query = parsed.path + (f"?{parsed.query}" if parsed.query else "")
        if parsed.port == 8181:
            response = await portal_client.get(path_and_query, follow_redirects=False)
            assert response.status_code in {200, 302, 400}, challenge.challenge_id
            if response.status_code == 302:
                assert response.headers.get("location") != challenge.control_url, challenge.challenge_id
        elif parsed.port == 8182:
            response = await idp_client.get(path_and_query, follow_redirects=False)
            assert response.status_code == 400, challenge.challenge_id
        elif parsed.port in {8185, 8186}:
            response = httpx.get(challenge.control_url, follow_redirects=False, timeout=3)
            assert response.status_code == 400, challenge.challenge_id
        elif parsed.port in {8187, 8188}:
            # Framework runtime controls are exercised by test_framework_services.py.
            continue
        else:
            pytest.fail(f"Unexpected learner control host/port: {challenge.control_url}")

    header_challenge = next(item for item in CHALLENGES if item.challenge_id == "forwarded-host")
    assert "/redirect/forwarded-safe" in (header_challenge.control_request_example or "")


def test_http_method_learning_recipes_render_one_command_per_line():
    from redirect_academy.learning import CHALLENGES

    challenge = next(item for item in CHALLENGES if item.challenge_id == "http-methods")
    methods = ("HEAD", "PUT", "PATCH", "DELETE")
    assert challenge.request_example is not None
    assert challenge.control_request_example is not None
    assert len(challenge.request_example.splitlines()) == 4
    assert len(challenge.control_request_example.splitlines()) == 4
    assert all(
        f"-X {method}" in line
        for method, line in zip(methods, challenge.request_example.splitlines(), strict=True)
    )
    assert all(
        f"-X {method}" in line
        for method, line in zip(methods, challenge.control_request_example.splitlines(), strict=True)
    )


def test_public_learning_challenges_do_not_import_or_expose_ground_truth_labels():
    from redirect_academy.learning import CHALLENGES

    assert len(CHALLENGES) == 35
    assert len({item.challenge_id for item in CHALLENGES}) == len(CHALLENGES)
    assert {item.level for item in CHALLENGES} == {0, 1, 2, 3, 4, 5, 6}
    assert all(len(item.hints) == 3 for item in CHALLENGES)
    assert all(
        (item.control_url and item.control_url.startswith("http://localhost:"))
        or item.control_request_example
        for item in CHALLENGES
    )
    assert not any(hasattr(item, "expected") for item in CHALLENGES)
    assert not any(hasattr(item, "case_id") for item in CHALLENGES)


@pytest.mark.asyncio
async def test_oauth_oidc_manifest_recipes_execute_on_mounted_idp(idp_client):
    from redirect_academy.oauth_service.app import (
        ATTACKER_POST_LOGOUT,
        ATTACKER_REDIRECT_PREFIX,
        ATTACKER_REDIRECT_SUBSTRING,
        ATTACKER_REDIRECT_WILDCARD,
    )

    records = {record['case_id']: record for record in as_dicts()}
    probes = {
        'oauth-redirect-uri-prefix': ATTACKER_REDIRECT_PREFIX,
        'oauth-redirect-uri-substring': ATTACKER_REDIRECT_SUBSTRING,
        'oauth-redirect-uri-wildcard': ATTACKER_REDIRECT_WILDCARD,
        'oidc-post-logout-unvalidated': ATTACKER_POST_LOGOUT,
        'safe-oauth-redirect-uri-exact': ATTACKER_REDIRECT_PREFIX,
        'safe-oidc-post-logout-allowlist': ATTACKER_POST_LOGOUT,
    }
    for case_id, destination in probes.items():
        record = records[case_id]
        recipe = record['request_recipe']
        params = {
            key: value.replace('{destination}', destination)
                        .replace('{state}', 'recipe-state')
                        .replace('{nonce}', 'recipe-nonce')
            if isinstance(value, str) else value
            for key, value in recipe['query_params'].items()
        }
        response = await idp_client.get(
            '/oauth2' + recipe['url'], params=params, follow_redirects=False
        )
        expected_status = 302 if record['expected'] == 'vulnerable' else 400
        assert response.status_code == expected_status, (
            case_id, response.status_code, response.text
        )


def test_browser_required_flags_follow_actual_evidence_requirements():
    records = {record['case_id']: record for record in as_dicts()}
    for case_id in ('safe-node-whatwg-triple-slash', 'safe-node-whatwg-quad-slash',
                    'srv-refresh', 'srv-meta', 'safe-refresh', 'safe-meta'):
        assert records[case_id]['browser_required'] is False
    for case_id in ('node-legacy-triple-slash', 'node-legacy-quad-slash',
                    'go-backslash-relative', 'weak-relative-slash'):
        assert records[case_id]['browser_required'] is True
