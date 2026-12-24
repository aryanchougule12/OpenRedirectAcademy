from __future__ import annotations

import json
import time
from urllib.parse import quote, urlsplit

import httpx
import pytest
from runtime_support import launch_chromium, skip_or_fail_missing_runtime

pytestmark = pytest.mark.browser
PORTAL = "http://127.0.0.1:8181"
IDP = "http://127.0.0.1:8182"
ATTACKER = "http://localhost:8183"
NODE = "http://localhost:8185"


def _playwright():
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        skip_or_fail_missing_runtime("Install the optional browser extra to run Chromium tests")
    return sync_playwright


def _launch_browser(playwright):
    return launch_chromium(
        playwright,
        args=["--host-resolver-rules=MAP *.localhost 127.0.0.1,EXCLUDE localhost"],
    )


def test_browser_launcher_uses_playwright_configured_executable(tmp_path, monkeypatch):
    executable = tmp_path / "chromium"
    executable.write_text("test executable", encoding="utf-8")
    calls = []

    class Chromium:
        executable_path = str(executable)

        @staticmethod
        def launch(**kwargs):
            calls.append(kwargs)
            return "browser"

    monkeypatch.setattr("runtime_support.shutil.which", lambda _name: None)
    assert _launch_browser(type("Playwright", (), {"chromium": Chromium})()) == "browser"
    assert calls[0]["executable_path"] == str(executable)


def test_browser_launcher_fails_when_found_executable_cannot_launch(tmp_path, monkeypatch):
    executable = tmp_path / "chromium"
    executable.write_text("test executable", encoding="utf-8")

    class Chromium:
        executable_path = str(executable)

        @staticmethod
        def launch(**_kwargs):
            raise RuntimeError("invalid browser configuration")

    monkeypatch.setattr("runtime_support.shutil.which", lambda _name: None)
    with pytest.raises(pytest.fail.Exception, match="found but could not launch"):
        _launch_browser(type("Playwright", (), {"chromium": Chromium})())


def _goto(page, url: str, **kwargs):
    try:
        return page.goto(url, **kwargs)
    except Exception as exc:
        if "ERR_BLOCKED_BY_ADMINISTRATOR" in str(exc):
            skip_or_fail_missing_runtime("This execution environment's managed Chromium URLBlocklist blocks all local HTTP navigation")
        raise


def _target(case: str) -> str:
    return quote(f"{ATTACKER}/collect?case={case}", safe="")


def _is_local_sink_url(url: str, path: str) -> bool:
    try:
        parsed = urlsplit(url)
        return (
            parsed.scheme == "http"
            and parsed.port == 8183
            and parsed.hostname in {"localhost", "127.0.0.1", "evil.localhost"}
            and parsed.path == path
        )
    except ValueError:
        return False


def _wait_for_sink_url(page, path: str = "/collect", timeout: int = 7000) -> None:
    page.wait_for_url(lambda url: _is_local_sink_url(url, path), timeout=timeout)


def _reset_events() -> None:
    httpx.post(f"{ATTACKER}/events/reset", timeout=2)


def _wait_for_case(case: str, timeout: float = 7.0, min_hits: int = 1) -> dict:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        events = httpx.get(f"{ATTACKER}/events.json", timeout=2).json()["events"]
        matches = [event for event in events if event["query"].get("case") == case]
        if len(matches) >= min_hits:
            return matches[-1]
        time.sleep(0.1)
    pytest.fail(f"Controlled attacker sink received fewer than {min_hits} hit(s) for case={case!r}")


def _wait_for_attacker(page, case: str):
    _wait_for_sink_url(page, "/collect")
    event = _wait_for_case(case)
    assert event["path"] == "/collect"


def _wait_for_event_count(count: int, timeout: float = 7.0) -> list[dict]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        events = httpx.get(f"{ATTACKER}/events.json", timeout=2).json()["events"]
        if len(events) >= count:
            return events
        time.sleep(0.1)
    pytest.fail(f"Controlled attacker sink received fewer than {count} events")


def test_real_browser_follows_server_location_and_javascript_navigation(live_services):
    _reset_events()
    sync_playwright = _playwright()
    with sync_playwright() as p:
        browser = _launch_browser(p)

        page = browser.new_page()
        _goto(page, f"{PORTAL}/redirect/raw?url={_target('http-location')}")
        _wait_for_attacker(page, "http-location")

        page = browser.new_page()
        _goto(page, f"{PORTAL}/redirect/js?url={_target('js-href')}")
        _wait_for_attacker(page, "js-href")

        page = browser.new_page()
        _goto(page, f"{PORTAL}/redirect/js-assign?url={_target('js-assign')}")
        _wait_for_attacker(page, "js-assign")

        page = browser.new_page()
        _goto(page, f"{PORTAL}/redirect/js-replace?url={_target('js-replace')}")
        _wait_for_attacker(page, "js-replace")
        browser.close()


def test_real_browser_executes_meta_and_refresh_navigation(live_services):
    _reset_events()
    sync_playwright = _playwright()
    with sync_playwright() as p:
        browser = _launch_browser(p)
        page = browser.new_page()
        _goto(page, f"{PORTAL}/redirect/meta?url={_target('meta-refresh')}", wait_until="domcontentloaded")
        _wait_for_attacker(page, "meta-refresh")

        page = browser.new_page()
        _goto(page, f"{PORTAL}/redirect/refresh?url={_target('http-refresh')}", wait_until="domcontentloaded")
        _wait_for_attacker(page, "http-refresh")
        browser.close()


def test_dom_sources_fragment_referrer_window_name_and_postmessage(live_services):
    _reset_events()
    sync_playwright = _playwright()
    with sync_playwright() as p:
        browser = _launch_browser(p)

        page = browser.new_page()
        _goto(page, f"{PORTAL}/client/hash#{_target('fragment-source')}")
        _wait_for_attacker(page, "fragment-source")

        page = browser.new_page()
        _goto(page, f"{PORTAL}/dashboard")
        page.evaluate(f"window.name = {json.dumps(ATTACKER + '/collect?case=window-name')}")
        _goto(page, f"{PORTAL}/client/window-name")
        _wait_for_attacker(page, "window-name")

        page = browser.new_page()
        _goto(page, f"{PORTAL}/client/postmessage-parent?url={_target('postmessage-source')}")
        _wait_for_case("postmessage-source")

        _reset_events()
        page = browser.new_page()
        _goto(page, f"{ATTACKER}/collect?case=referrer-source")
        page.evaluate(f"window.location.href = {json.dumps(PORTAL + '/client/referrer?go=1')}")
        _wait_for_sink_url(page, "/")
        events = _wait_for_event_count(2)
        assert events[0]["query"].get("case") == "referrer-source"
        assert events[-1]["path"] == "/"
        browser.close()


def test_user_gesture_window_open_and_authentication_redirect_flows(live_services):
    _reset_events()
    sync_playwright = _playwright()
    with sync_playwright() as p:
        browser = _launch_browser(p)

        page = browser.new_page()
        _goto(page, f"{PORTAL}/redirect/window-open?url={_target('window-open')}")
        with page.expect_popup() as popup_info:
            page.click("#go")
        popup = popup_info.value
        _wait_for_sink_url(popup, "/collect")
        _wait_for_case("window-open")

        page = browser.new_page()
        redirect_uri = "http://localhost:8181@localhost:8183/collect?case=oauth-code-marker"
        _goto(page, f"{IDP}/authorize?client_id=academy-client&mode=vulnerable&redirect_uri={quote(redirect_uri, safe='')}&state=training")
        _wait_for_attacker(page, "oauth-code-marker")

        page = browser.new_page()
        oidc_logout_target = "http://localhost:8181@127.0.0.1:8183/collect?case=oidc-post-logout"
        oidc_logout_url = (
            f"{IDP}/logout?client_id=academy-client"
            f"&post_logout_redirect_uri={quote(oidc_logout_target, safe='')}"
            "&id_token_hint=ACADEMY-LOGOUT-HINT-NOT-A-REAL-TOKEN&state=training"
        )
        _goto(page, oidc_logout_url)
        _wait_for_attacker(page, "oidc-post-logout")

        page = browser.new_page()
        secure_logout_uri = "http://localhost:8181/signed-out"
        secure_logout_url = (
            f"{IDP}/logout?client_id=academy-client&mode=secure"
            f"&post_logout_redirect_uri={quote(secure_logout_uri, safe='')}"
            "&id_token_hint=ACADEMY-LOGOUT-HINT-NOT-A-REAL-TOKEN&state=training"
        )
        _goto(page, secure_logout_url)
        page.wait_for_url(lambda url: url.startswith(secure_logout_uri), timeout=7000)
        assert "state=training" in page.url

        page = browser.new_page()
        relay = f"{ATTACKER}/collect?case=saml-relaystate"
        _goto(page, f"{PORTAL}/saml/acs?RelayState={quote(relay, safe='')}")
        _wait_for_attacker(page, "saml-relaystate")
        browser.close()


def test_fixed_external_destination_is_independent_of_user_input(live_services):
    _reset_events()
    sync_playwright = _playwright()
    with sync_playwright() as p:
        browser = _launch_browser(p)
        page = browser.new_page()
        _goto(page, f"{PORTAL}/partners/logout?next={_target('should-not-appear')}")
        _wait_for_sink_url(page, "/fixed-partner")
        assert "should-not-appear" not in page.url
        events = httpx.get(f"{ATTACKER}/events.json", timeout=2).json()["events"]
        assert any(event["path"] == "/fixed-partner" for event in events)
        assert not any(event["query"].get("case") == "should-not-appear" for event in events)
        browser.close()


def test_browser_url_normalization_for_backslash_unicode_and_numeric_hosts(live_services):
    _reset_events()
    sync_playwright = _playwright()
    with sync_playwright() as p:
        browser = _launch_browser(p)
        page = browser.new_page()

        _goto(page, f"{PORTAL}/continue/path?next=%2F%5C127.0.0.1%3A8183%2Fcollect%3Fcase%3Dbackslash")
        _wait_for_attacker(page, "backslash")

        page = browser.new_page()
        control_value = quote("http://local\thost:8181@localhost:8183/collect?case=control-strip", safe="")
        _goto(page, f"{PORTAL}/settings/continue?url={control_value}")
        _wait_for_attacker(page, "control-strip")

        page = browser.new_page()
        unicode_target = quote("http://evil。localhost:8183/collect?case=unicode-dot", safe="")
        _goto(page, f"{PORTAL}/partners/open?url={unicode_target}")
        _wait_for_attacker(page, "unicode-dot")

        page = browser.new_page()
        numeric_target = quote("http://2130706433:8183/collect?case=numeric-ip", safe="")
        _goto(page, f"{PORTAL}/assets/preview?url={numeric_target}")
        _wait_for_attacker(page, "numeric-ip")
        browser.close()


def test_python_urllib_parse_open_redirects_reach_local_sink(live_services):
    _reset_events()
    sync_playwright = _playwright()
    with sync_playwright() as p:
        browser = _launch_browser(p)

        page = browser.new_page()
        port_target = quote(ATTACKER + "/collect?case=python-urlsplit-port", safe="")
        _goto(page, f"{PORTAL}/framework/python/host-only?next={port_target}")
        _wait_for_attacker(page, "python-urlsplit-port")

        page = browser.new_page()
        network_path = quote("//localhost:8183/collect?case=python-urljoin-network-path", safe="")
        _goto(page, f"{PORTAL}/framework/python/urljoin?next={network_path}")
        _wait_for_attacker(page, "python-urljoin-network-path")

        # Both secure counterparts must reject the same authority replacement.
        page = browser.new_page()
        safe_authority = _goto(
            page,
            f"{PORTAL}/framework/python/authority-safe?next={quote(ATTACKER + '/collect?case=blocked-safe-authority', safe='')}",
        )
        assert safe_authority is not None and safe_authority.status == 400
        assert page.url.startswith(PORTAL + "/framework/python/authority-safe")

        page = browser.new_page()
        safe_relative = _goto(page, f"{PORTAL}/framework/python/relative-safe?next={network_path}")
        assert safe_relative is not None and safe_relative.status == 400
        assert page.url.startswith(PORTAL + "/framework/python/relative-safe")
        browser.close()


def test_node_legacy_parser_redirects_reach_only_local_sink(node_service):
    _reset_events()
    sync_playwright = _playwright()
    with sync_playwright() as p:
        browser = _launch_browser(p)
        for route, value, case in (
            (
                "legacy-triple-slash",
                "http:///localhost:8183/collect?case=node-triple-slash",
                "node-triple-slash",
            ),
            (
                "legacy-quad-slash",
                "http:////localhost:8183/collect?case=node-quad-slash",
                "node-quad-slash",
            ),
        ):
            page = browser.new_page()
            _goto(page, f"{NODE}/framework/node/{route}?next={quote(value, safe='')}")
            _wait_for_attacker(page, case)
            page.close()

        for route, value in (
            (
                "whatwg-triple-safe",
                "http:///localhost:8183/collect?case=node-safe-triple",
            ),
            (
                "whatwg-quad-safe",
                "http:////localhost:8183/collect?case=node-safe-quad",
            ),
        ):
            page = browser.new_page()
            response = _goto(page, f"{NODE}/framework/node/{route}?next={quote(value, safe='')}")
            assert response is not None and response.status == 400
            assert page.url.startswith(NODE + "/framework/node/")
            page.close()
        browser.close()



def test_dom_query_source_and_same_origin_controls(live_services):
    _reset_events()
    sync_playwright = _playwright()
    with sync_playwright() as p:
        browser = _launch_browser(p)
        page = browser.new_page()
        _goto(page, f"{PORTAL}/client/query?url={_target('dom-query')}")
        _wait_for_attacker(page, "dom-query")

        page = browser.new_page()
        _goto(page, f"{PORTAL}/client/query-safe?url={_target('safe-dom-query')}")
        page.wait_for_timeout(300)
        assert page.url.startswith(PORTAL + "/client/query-safe")

        page = browser.new_page()
        _goto(page, f"{PORTAL}/client/hash-safe#{_target('safe-dom-fragment')}")
        page.wait_for_timeout(300)
        assert page.url.startswith(PORTAL + "/client/hash-safe")

        page = browser.new_page()
        _goto(page, f"{ATTACKER}/collect?case=referrer-safe-seed")
        page.evaluate(f"window.location.href = {json.dumps(PORTAL + '/client/referrer-safe?go=1')}")
        page.wait_for_timeout(300)
        assert page.url.startswith(PORTAL + "/client/referrer-safe")

        page = browser.new_page()
        _goto(page, f"{PORTAL}/dashboard")
        page.evaluate(f"window.name = {json.dumps(ATTACKER + '/collect?case=safe-dom-window-name')}")
        _goto(page, f"{PORTAL}/client/window-name-safe")
        page.wait_for_timeout(300)
        assert page.url.startswith(PORTAL + "/client/window-name-safe")

        page = browser.new_page()
        _goto(page, f"{PORTAL}/client/postmessage-parent-safe?url={_target('safe-dom-postmessage')}")
        page.wait_for_timeout(300)
        assert page.url.startswith(PORTAL + "/client/postmessage-parent-safe")

        events = httpx.get(f"{ATTACKER}/events.json", timeout=2).json()["events"]
        observed = {event["query"].get("case") for event in events}
        assert "dom-query" in observed
        assert not any(str(case).startswith("safe-dom-") for case in observed)
        browser.close()


def test_window_open_secure_counterpart_does_not_open_external_destination(live_services):
    _reset_events()
    sync_playwright = _playwright()
    with sync_playwright() as p:
        browser = _launch_browser(p)
        page = browser.new_page()
        _goto(page, f"{PORTAL}/redirect/window-open-safe?url={_target('safe-window-open')}")
        page.click("#go")
        page.wait_for_timeout(300)
        assert page.url.startswith(PORTAL + "/redirect/window-open-safe")
        events = httpx.get(f"{ATTACKER}/events.json", timeout=2).json()["events"]
        assert not any(event["query"].get("case") == "safe-window-open" for event in events)
        browser.close()



def test_safe_refresh_and_meta_redirects_stay_same_origin(live_services):
    _reset_events()
    sync_playwright = _playwright()
    with sync_playwright() as p:
        browser = _launch_browser(p)
        for route in (
            f"/redirect/refresh-safe?url={_target('safe-refresh')}",
            f"/redirect/meta-safe?url={_target('safe-meta')}",
        ):
            page = browser.new_page()
            _goto(page, PORTAL + route, wait_until="domcontentloaded")
            page.wait_for_timeout(500)
            assert page.url.startswith(PORTAL + route.split('?')[0])
            page.close()
        events = httpx.get(f"{ATTACKER}/events.json", timeout=2).json()["events"]
        assert not any(event["query"].get("case") in {"safe-refresh", "safe-meta"} for event in events)
        browser.close()

