# ruff: noqa: I001
"""Live integration tests for the .NET and Spring redirect fixtures."""

from __future__ import annotations

import httpx


ASP_NET = "http://localhost:8187"
SPRING = "http://localhost:8188"
SINK = "http://localhost:8183/collect?case=framework-fixture"


def test_aspnet_core_host_only_check_and_exact_origin_control(live_services, aspnet_service):
    vulnerable = httpx.get(
        f"{ASP_NET}/framework/aspnet/host-only",
        params={"next": SINK},
        follow_redirects=False,
        timeout=3,
    )
    assert vulnerable.status_code == 302
    assert vulnerable.headers["location"] == SINK

    unrelated_local_port = httpx.get(
        f"{ASP_NET}/framework/aspnet/host-only",
        params={"next": "http://localhost:9999/collect"},
        follow_redirects=False,
        timeout=3,
    )
    assert unrelated_local_port.status_code == 400

    safe = httpx.get(
        f"{ASP_NET}/framework/aspnet/exact-origin-safe",
        params={"next": SINK},
        follow_redirects=False,
        timeout=3,
    )
    assert safe.status_code == 400

    accepted_same_origin = httpx.get(
        f"{ASP_NET}/framework/aspnet/exact-origin-safe",
        params={"next": f"{ASP_NET}/dashboard"},
        follow_redirects=False,
        timeout=3,
    )
    assert accepted_same_origin.status_code == 302
    assert accepted_same_origin.headers["location"] == f"{ASP_NET}/dashboard"


def test_aspnet_core_network_path_bypass_and_secure_relative_control(live_services, aspnet_service):
    network_path = "//localhost:8183/collect?case=aspnet-network-path"
    vulnerable = httpx.get(
        f"{ASP_NET}/framework/aspnet/relative-prefix",
        params={"next": network_path},
        follow_redirects=False,
        timeout=3,
    )
    assert vulnerable.status_code == 302
    assert vulnerable.headers["location"] == network_path

    safe = httpx.get(
        f"{ASP_NET}/framework/aspnet/relative-safe",
        params={"next": network_path},
        follow_redirects=False,
        timeout=3,
    )
    assert safe.status_code == 400

    benign = httpx.get(
        f"{ASP_NET}/framework/aspnet/relative-safe",
        params={"next": "/dashboard"},
        follow_redirects=False,
        timeout=3,
    )
    assert benign.status_code == 302
    assert benign.headers["location"] == "/dashboard"


def test_spring_prefix_userinfo_confusion_and_exact_origin_control(live_services, spring_service):
    crafted = "http://localhost:8188@localhost:8183/collect?case=spring-userinfo"
    vulnerable = httpx.get(
        f"{SPRING}/framework/spring/prefix-authority",
        params={"next": crafted},
        follow_redirects=False,
        timeout=3,
    )
    assert vulnerable.status_code == 302
    assert vulnerable.headers["location"] == crafted

    safe = httpx.get(
        f"{SPRING}/framework/spring/exact-origin-safe",
        params={"next": crafted},
        follow_redirects=False,
        timeout=3,
    )
    assert safe.status_code == 400

    accepted_same_origin = httpx.get(
        f"{SPRING}/framework/spring/exact-origin-safe",
        params={"next": f"{SPRING}/dashboard"},
        follow_redirects=False,
        timeout=3,
    )
    assert accepted_same_origin.status_code == 302
    assert accepted_same_origin.headers["location"] == f"{SPRING}/dashboard"


def test_spring_network_path_bypass_and_secure_relative_control(live_services, spring_service):
    network_path = "//localhost:8183/collect?case=spring-network-path"
    vulnerable = httpx.get(
        f"{SPRING}/framework/spring/relative-prefix",
        params={"next": network_path},
        follow_redirects=False,
        timeout=3,
    )
    assert vulnerable.status_code == 302
    assert vulnerable.headers["location"] == network_path

    safe = httpx.get(
        f"{SPRING}/framework/spring/relative-safe",
        params={"next": network_path},
        follow_redirects=False,
        timeout=3,
    )
    assert safe.status_code == 400

    benign = httpx.get(
        f"{SPRING}/framework/spring/relative-safe",
        params={"next": "/dashboard"},
        follow_redirects=False,
        timeout=3,
    )
    assert benign.status_code == 302
    assert benign.headers["location"] == f"{SPRING}/dashboard"
