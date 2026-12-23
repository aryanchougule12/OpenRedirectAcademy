"""Runtime-backed tests for the synthetic OAuth2/OIDC authorization server.

These drive the real ASGI app in-process via httpx ASGITransport (replicating
the ``idp_client`` fixture pattern from conftest.py), so every assertion below
exercises the actual validation logic rather than a stub.
"""

from __future__ import annotations

import httpx
import pytest
import pytest_asyncio

from redirect_academy.oauth_service.app import (
    ATTACKER_POST_LOGOUT,
    ATTACKER_REDIRECT_PREFIX,
    ATTACKER_REDIRECT_SUBSTRING,
    ATTACKER_REDIRECT_WILDCARD,
    LOGOUT_HINT_MARKER,
    REGISTERED_CLIENT_ID,
    s256_challenge,
)
from redirect_academy.oauth_service.app import app as oauth_app

REGISTERED_REDIRECT = "https://app.academy.example/oauth/callback"
REGISTERED_POST_LOGOUT = "https://app.academy.example/signed-out"
VERIFIER = "academy-code-verifier-0123456789-abcdefghijklmnop"
CHALLENGE = s256_challenge(VERIFIER)


@pytest_asyncio.fixture
async def oauth_client():
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=oauth_app),
        base_url="http://oauth.local",
    ) as client:
        yield client


def _authorize_params(redirect_uri: str, mode: str, match: str = "prefix", **over):
    params = {
        "response_type": "code",
        "client_id": REGISTERED_CLIENT_ID,
        "redirect_uri": redirect_uri,
        "scope": "openid profile",
        "state": "state-xyz-123",
        "nonce": "nonce-abc-789",
        "code_challenge": CHALLENGE,
        "code_challenge_method": "S256",
        "mode": mode,
        "match": match,
    }
    params.update(over)
    return params


# --------------------------------------------------------------------------
# Vulnerable redirect_uri matchers: each leaks the code to an attacker host.
# --------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("match", "attacker"),
    [
        ("prefix", ATTACKER_REDIRECT_PREFIX),
        ("substring", ATTACKER_REDIRECT_SUBSTRING),
        ("wildcard", ATTACKER_REDIRECT_WILDCARD),
    ],
)
async def test_vulnerable_redirect_uri_leaks_code(oauth_client, match, attacker):
    resp = await oauth_client.get(
        "/authorize", params=_authorize_params(attacker, "vulnerable", match)
    )
    assert resp.status_code == 302
    location = resp.headers["location"]
    # The code (would-be token) is redirected to the attacker-controlled host.
    assert location.startswith(attacker)
    assert "code=ACADEMY-OAUTH-CODE-" in location
    assert "state=state-xyz-123" in location


async def test_secure_redirect_uri_rejects_attacker_hosts(oauth_client):
    for attacker in (
        ATTACKER_REDIRECT_PREFIX,
        ATTACKER_REDIRECT_SUBSTRING,
        ATTACKER_REDIRECT_WILDCARD,
    ):
        resp = await oauth_client.get(
            "/authorize", params=_authorize_params(attacker, "secure")
        )
        assert resp.status_code == 400
        assert resp.json()["error"] == "invalid_redirect_uri"


async def test_secure_redirect_uri_accepts_registered(oauth_client):
    resp = await oauth_client.get(
        "/authorize", params=_authorize_params(REGISTERED_REDIRECT, "secure")
    )
    assert resp.status_code == 302
    assert resp.headers["location"].startswith(REGISTERED_REDIRECT)


# --------------------------------------------------------------------------
# state / nonce / PKCE are actually enforced.
# --------------------------------------------------------------------------
async def test_state_required(oauth_client):
    resp = await oauth_client.get(
        "/authorize",
        params=_authorize_params(REGISTERED_REDIRECT, "secure", state=""),
    )
    assert resp.status_code == 400
    assert resp.json()["error"] == "invalid_request"


async def test_nonce_required(oauth_client):
    resp = await oauth_client.get(
        "/authorize",
        params=_authorize_params(REGISTERED_REDIRECT, "secure", nonce=""),
    )
    assert resp.status_code == 400


async def test_pkce_plain_downgrade_rejected(oauth_client):
    resp = await oauth_client.get(
        "/authorize",
        params=_authorize_params(
            REGISTERED_REDIRECT, "secure", code_challenge_method="plain"
        ),
    )
    assert resp.status_code == 400


async def _issue_code(oauth_client, redirect_uri=REGISTERED_REDIRECT):
    resp = await oauth_client.get(
        "/authorize", params=_authorize_params(redirect_uri, "secure")
    )
    assert resp.status_code == 302
    location = resp.headers["location"]
    code = location.split("code=", 1)[1].split("&", 1)[0]
    return code


async def test_token_marker_valid_pkce_roundtrips_nonce(oauth_client):
    code = await _issue_code(oauth_client)
    resp = await oauth_client.post(
        "/token-marker",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": REGISTERED_REDIRECT,
            "client_id": REGISTERED_CLIENT_ID,
            "code_verifier": VERIFIER,
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["nonce"] == "nonce-abc-789"
    assert body["state"] == "state-xyz-123"
    assert "NOT-A-REAL-TOKEN" in body["access_marker"]


async def test_token_marker_tampered_verifier_rejected(oauth_client):
    code = await _issue_code(oauth_client)
    resp = await oauth_client.post(
        "/token-marker",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": REGISTERED_REDIRECT,
            "client_id": REGISTERED_CLIENT_ID,
            "code_verifier": VERIFIER + "-tampered",
        },
    )
    assert resp.status_code == 400
    assert resp.json()["error"] == "invalid_grant"


async def test_token_marker_code_is_single_use(oauth_client):
    code = await _issue_code(oauth_client)
    form = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": REGISTERED_REDIRECT,
        "client_id": REGISTERED_CLIENT_ID,
        "code_verifier": VERIFIER,
    }
    first = await oauth_client.post("/token-marker", data=form)
    assert first.status_code == 200
    replay = await oauth_client.post("/token-marker", data=form)
    assert replay.status_code == 400
    assert replay.json()["error"] == "invalid_grant"


async def test_token_marker_redirect_uri_must_match(oauth_client):
    code = await _issue_code(oauth_client)
    resp = await oauth_client.post(
        "/token-marker",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": "https://app.academy.example/other",
            "client_id": REGISTERED_CLIENT_ID,
            "code_verifier": VERIFIER,
        },
    )
    assert resp.status_code == 400


# --------------------------------------------------------------------------
# OIDC RP-initiated logout: post_logout_redirect_uri.
# --------------------------------------------------------------------------
def _logout_params(redirect_uri: str, mode: str, **over):
    params = {
        "client_id": REGISTERED_CLIENT_ID,
        "post_logout_redirect_uri": redirect_uri,
        "state": "logout-state-1",
        "id_token_hint": LOGOUT_HINT_MARKER,
        "mode": mode,
    }
    params.update(over)
    return params


async def test_vulnerable_logout_redirects_to_attacker(oauth_client):
    resp = await oauth_client.get(
        "/logout", params=_logout_params(ATTACKER_POST_LOGOUT, "vulnerable")
    )
    assert resp.status_code == 302
    assert resp.headers["location"].startswith(ATTACKER_POST_LOGOUT)


async def test_secure_logout_rejects_attacker(oauth_client):
    resp = await oauth_client.get(
        "/logout", params=_logout_params(ATTACKER_POST_LOGOUT, "secure")
    )
    assert resp.status_code == 400
    assert resp.json()["error"] == "invalid_post_logout_redirect_uri"


async def test_secure_logout_accepts_registered(oauth_client):
    resp = await oauth_client.get(
        "/logout", params=_logout_params(REGISTERED_POST_LOGOUT, "secure")
    )
    assert resp.status_code == 302
    assert resp.headers["location"].startswith(REGISTERED_POST_LOGOUT)


async def test_logout_requires_hint_marker(oauth_client):
    resp = await oauth_client.get(
        "/logout",
        params=_logout_params(REGISTERED_POST_LOGOUT, "secure", id_token_hint="nope"),
    )
    assert resp.status_code == 400
    assert resp.json()["error"] == "invalid_logout_hint"
