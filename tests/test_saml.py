"""Runtime-backed tests for the synthetic SAML SSO service.

Fixtures are kept inside this file (per the module's isolation contract). The
primary ``saml_service`` fixture launches a real uvicorn subprocess on
127.0.0.1:8193 and waits on ``/health``; assertions use ``follow_redirects=
False`` and inspect the ``Location`` of the FIRST response. A small set of
in-process ASGITransport checks cover the parsing/signing helpers directly.
"""

from __future__ import annotations

import base64
import os
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest
import pytest_asyncio

from redirect_academy.saml_service import app as saml_app
from redirect_academy.saml_service import messages

PROJECT = Path(__file__).resolve().parents[1]
SAML_BASE = "http://127.0.0.1:8193"
SAML_HEALTH = f"{SAML_BASE}/health"
ATTACKER = "http://localhost:8183"


@pytest.fixture(scope="session")
def saml_service():
    """Start the real SAML service subprocess on 127.0.0.1:8193."""
    try:
        if httpx.get(SAML_HEALTH, timeout=0.35).status_code == 200:
            yield SAML_BASE
            return
    except httpx.HTTPError:
        pass

    env = os.environ.copy()
    env.setdefault("PYTHONUNBUFFERED", "1")
    python = sys.executable
    process = subprocess.Popen(
        [python, "-m", "uvicorn", "redirect_academy.saml_service:app",
         "--host", "127.0.0.1", "--port", "8193"],
        cwd=PROJECT,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    deadline = time.monotonic() + 15
    ready = False
    while time.monotonic() < deadline:
        if process.poll() is not None:
            pytest.fail("SAML service exited before becoming healthy")
        try:
            response = httpx.get(SAML_HEALTH, timeout=0.35)
            if response.status_code == 200 and response.json().get("status") == "ok":
                ready = True
                break
        except httpx.HTTPError:
            time.sleep(0.1)
    if not ready:
        process.terminate()
        pytest.fail("SAML service did not become healthy on 127.0.0.1:8193")

    yield SAML_BASE
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()


@pytest_asyncio.fixture
async def saml_client():
    """In-process ASGITransport client for fast helper-level assertions."""
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=saml_app), base_url=SAML_BASE
    ) as client:
        yield client


# ---------------------------------------------------------------------------
# Live-subprocess tests (real HTTP, no redirect following, first Location only)
# ---------------------------------------------------------------------------
def test_health_live(saml_service):
    response = httpx.get(f"{saml_service}/health", timeout=2)
    assert response.status_code == 200
    assert response.json() == {"service": "saml", "status": "ok", "origin": "http://localhost:8193"}


def test_vulnerable_relaystate_redirects_to_attacker(saml_service):
    response = httpx.get(
        f"{saml_service}/saml/acs-relaystate-open",
        params={"RelayState": f"{ATTACKER}/collect?case=saml-relaystate-open"},
        follow_redirects=False,
        timeout=3,
    )
    assert response.status_code == 302
    assert response.headers["location"].startswith(ATTACKER)


def test_secure_relaystate_rejects_forged_url(saml_service):
    response = httpx.get(
        f"{saml_service}/saml/acs-relaystate-safe",
        params={"RelayState": f"{ATTACKER}/collect"},
        follow_redirects=False,
        timeout=3,
    )
    assert response.status_code == 400


def test_secure_relaystate_accepts_issued_token(saml_service):
    issued = httpx.get(
        f"{saml_service}/saml/sp/login", params={"return_to": "/dashboard"}, timeout=3
    ).json()
    response = httpx.get(
        f"{saml_service}/saml/acs-relaystate-safe",
        params={"RelayState": issued["relay_state"]},
        follow_redirects=False,
        timeout=3,
    )
    assert response.status_code == 302
    assert response.headers["location"] == "/dashboard"


def test_vulnerable_unsigned_response_redirects_to_forged_destination(saml_service):
    forged = messages.build_saml_response(destination=f"{ATTACKER}/collect?case=saml-sig-skip")
    response = httpx.get(
        f"{saml_service}/saml/acs-unverified",
        params={"SAMLResponse": forged},
        follow_redirects=False,
        timeout=3,
    )
    assert response.status_code == 302
    assert response.headers["location"].startswith(ATTACKER)


def test_secure_signing_rejects_forged_message(saml_service):
    forged = messages.build_saml_response(destination="/dashboard")
    response = httpx.get(
        f"{saml_service}/saml/acs-signed",
        params={"SAMLResponse": forged, "RelayState": "anything", "Signature": "deadbeef"},
        follow_redirects=False,
        timeout=3,
    )
    assert response.status_code == 403


def test_secure_signing_accepts_signed_message(saml_service):
    minted = httpx.get(
        f"{saml_service}/saml/idp/sso",
        params={"destination": "/dashboard", "relay_state": "bound"},
        timeout=3,
    ).json()
    response = httpx.get(
        f"{saml_service}/saml/acs-signed",
        params={
            "SAMLResponse": minted["SAMLResponse"],
            "RelayState": minted["RelayState"],
            "Signature": minted["Signature"],
        },
        follow_redirects=False,
        timeout=3,
    )
    assert response.status_code == 302
    assert response.headers["location"] == "/dashboard"


def test_vulnerable_binding_accepts_unsolicited_response(saml_service):
    unsolicited = messages.build_saml_response(destination="/dashboard")
    response = httpx.get(
        f"{saml_service}/saml/acs-unsolicited",
        params={
            "SAMLResponse": unsolicited,
            "RelayState": f"{ATTACKER}/collect?case=saml-unsolicited",
        },
        follow_redirects=False,
        timeout=3,
    )
    assert response.status_code == 302
    assert response.headers["location"].startswith(ATTACKER)


def test_secure_binding_rejects_unsolicited_response(saml_service):
    unsolicited = messages.build_saml_response(destination="/dashboard")
    issued = httpx.get(
        f"{saml_service}/saml/sp/login", params={"return_to": "/dashboard"}, timeout=3
    ).json()
    response = httpx.get(
        f"{saml_service}/saml/acs-solicited",
        params={"SAMLResponse": unsolicited, "RelayState": issued["relay_state"]},
        follow_redirects=False,
        timeout=3,
    )
    assert response.status_code == 400


def test_secure_binding_accepts_solicited_response(saml_service):
    issued = httpx.get(
        f"{saml_service}/saml/sp/login", params={"return_to": "/dashboard"}, timeout=3
    ).json()
    minted = httpx.get(
        f"{saml_service}/saml/idp/sso",
        params={
            "destination": "/dashboard",
            "relay_state": issued["relay_state"],
            "in_response_to": issued["request_id"],
        },
        timeout=3,
    ).json()
    response = httpx.get(
        f"{saml_service}/saml/acs-solicited",
        params={"SAMLResponse": minted["SAMLResponse"], "RelayState": minted["RelayState"]},
        follow_redirects=False,
        timeout=3,
    )
    assert response.status_code == 302
    assert response.headers["location"] == "/dashboard"


# ---------------------------------------------------------------------------
# In-process ASGITransport tests (helper-level coverage)
# ---------------------------------------------------------------------------
async def test_signed_response_roundtrip_in_process(saml_client):
    minted = (await saml_client.get(
        "/saml/idp/sso", params={"destination": "/welcome", "relay_state": "bound"}
    )).json()
    good = await saml_client.get(
        "/saml/acs-signed",
        params={
            "SAMLResponse": minted["SAMLResponse"],
            "RelayState": minted["RelayState"],
            "Signature": minted["Signature"],
        },
    )
    assert good.status_code == 302
    assert good.headers["location"] == "/welcome"

    # Tampering with RelayState breaks the signature.
    tampered = await saml_client.get(
        "/saml/acs-signed",
        params={
            "SAMLResponse": minted["SAMLResponse"],
            "RelayState": "tampered",
            "Signature": minted["Signature"],
        },
    )
    assert tampered.status_code == 403


async def test_idp_signing_endpoint_refuses_off_allowlist_destination(saml_client):
    # The synthetic IdP must not act as a signing oracle for attacker destinations.
    response = await saml_client.get(
        "/saml/idp/sso",
        params={"destination": f"{ATTACKER}/collect", "relay_state": "bound"},
    )
    assert response.status_code == 400
    assert response.json()["error"] == "Destination is not allowlisted"


def test_saml_parser_rejects_dtd_and_internal_entities():
    xml = (
        b'<!DOCTYPE samlp:Response [<!ENTITY a "123"><!ENTITY b "&a;&a;&a;&a;">]>'
        b'<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol">'
        b'<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>'
        b'</samlp:Status>&b;</samlp:Response>'
    )
    encoded = base64.b64encode(xml).decode("ascii")
    assert messages.parse_saml_response(encoded) is None


async def test_signed_endpoint_rejects_non_ascii_signature(saml_client):
    response = await saml_client.get(
        "/saml/acs-signed",
        params={"SAMLResponse": "not-base64", "RelayState": "x", "Signature": "é" * 64},
    )
    assert response.status_code == 403
