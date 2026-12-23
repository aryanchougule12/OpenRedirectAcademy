from __future__ import annotations

from urllib.parse import quote

import httpx

from redirect_academy.config import ATTACKER_ORIGIN, PORTAL_ORIGIN


def test_python_node_and_java_services_are_reachable(live_services, node_service, java_service):
    for port in (8181, 8182, 8183, 8184, 8185, 8186):
        response = httpx.get(f"http://localhost:{port}/health", timeout=2)
        assert response.status_code == 200
        assert response.json()["status"] == "ok"


def test_aspnet_service_is_reachable(live_services, aspnet_service):
    response = httpx.get("http://localhost:8187/health", timeout=2)
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_spring_service_is_reachable(live_services, spring_service):
    response = httpx.get("http://localhost:8188/health", timeout=2)
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_attacker_sink_logs_synthetic_redirect_hits(live_services):
    httpx.post(f"{ATTACKER_ORIGIN}/events/reset", timeout=2)
    target = f"{ATTACKER_ORIGIN}/collect?case=live-service-check"
    response = httpx.get(
        f"{PORTAL_ORIGIN}/redirect/raw", params={"url": target}, follow_redirects=True, timeout=3
    )
    assert response.status_code == 200
    assert response.json()["message"] == "Request reached the controlled local sink"

    events = httpx.get(f"{ATTACKER_ORIGIN}/events.json", timeout=2).json()
    assert events["count"] == 1
    assert events["events"][0]["query"]["case"] == "live-service-check"


def test_server_side_fetch_follows_only_allowlisted_lab_redirects(live_services):
    internal = "http://localhost:8184/admin/preview"
    redirect = f"{PORTAL_ORIGIN}/redirect/raw?url={quote(internal, safe='')}"
    response = httpx.get(f"{PORTAL_ORIGIN}/fetch/preview", params={"url": redirect}, timeout=5)
    assert response.status_code == 200, response.text
    result = response.json()
    assert result["final_url"].endswith("/admin/preview")
    assert "ACADEMY_INTERNAL_DEMO_MARKER" in result["body_preview"]

    external = httpx.get(
        f"{PORTAL_ORIGIN}/fetch/preview", params={"url": "https://example.com/"}, timeout=3
    )
    assert external.status_code == 400


def test_server_side_fetch_rejects_unallowlisted_redirect_hops_and_caps_chains(live_services):
    # An allowlisted starting URL must not make a later redirect to an
    # unconfigured port or a hostname alias acceptable.
    for destination in (
        "http://localhost:9999/should-not-be-fetched",
        "http://evil.localhost:8183/collect?case=host-hop",
    ):
        redirect = f"{PORTAL_ORIGIN}/redirect/raw?url={quote(destination, safe='')}"
        response = httpx.get(
            f"{PORTAL_ORIGIN}/fetch/preview", params={"url": redirect}, timeout=5
        )
        assert response.status_code == 400
        assert "redirect hop left" in response.json()["error"].lower()

    # Build seven same-origin redirects. Six hops are the configured cap, so
    # the fetcher must stop rather than request the final dashboard URL.
    destination = f"{PORTAL_ORIGIN}/dashboard"
    for _ in range(7):
        destination = f"{PORTAL_ORIGIN}/redirect/raw?url={quote(destination, safe='')}"
    capped = httpx.get(
        f"{PORTAL_ORIGIN}/fetch/preview", params={"url": destination}, timeout=8
    )
    assert capped.status_code == 400
    assert capped.json()["error"] == "Redirect chain exceeded the lab hop limit"
    assert len(capped.json()["history"]) == 6
