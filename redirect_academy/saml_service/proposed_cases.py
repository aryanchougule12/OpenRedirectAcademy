"""Proposed manifest entries for the synthetic SAML SSO service.

These dicts mirror the fields of :class:`redirect_academy.manifest.Case` and are
provided SEPARATELY so the integration owner can merge them into the shared
``manifest.py`` -- this module does NOT edit the manifest. ``origin`` is
``"saml"`` (already declared in the manifest's ``Case.origin`` Literal) and all
case ids are prefixed ``saml-`` / ``safe-saml-``.

NOTE: the existing manifest already contains ``saml-relay`` / ``safe-saml-relay``
(a portal-origin route). The ids below are distinct and runtime-backed by the
new ``saml_service`` app on port 8193.
"""

from __future__ import annotations

# Each dict matches Case(case_id, path, method, parameter, surface, kind,
# expected, level, note, origin). level 4 keeps these at "Hard" difficulty,
# consistent with the other SSO/identity cases.
PROPOSED_CASES: tuple[dict[str, object], ...] = (
    {
        "case_id": "saml-relaystate-open",
        "path": "/saml/acs",
        "method": "GET",
        "parameter": "RelayState",
        "surface": "query",
        "kind": "location",
        "expected": "vulnerable",
        "level": 4,
        "note": "SAML ACS redirects to the raw browser-supplied RelayState without validation.",
        "origin": "saml",
    },
    {
        "case_id": "safe-saml-relaystate-token",
        "path": "/saml/acs-relaystate-safe",
        "method": "GET",
        "parameter": "RelayState",
        "surface": "query",
        "kind": "opaque-token-allowlist",
        "expected": "safe",
        "level": 4,
        "note": "RelayState must be a server-issued opaque token mapped to an allowlisted local path.",
        "origin": "saml",
    },
    {
        "case_id": "saml-sig-skip",
        "path": "/saml/acs-unverified",
        "method": "GET",
        "parameter": "SAMLResponse",
        "surface": "query",
        "kind": "location",
        "expected": "vulnerable",
        "level": 4,
        "note": "ACS trusts the Destination inside an unsigned, forgeable SAMLResponse (no signature check).",
        "origin": "saml",
    },
    {
        "case_id": "safe-saml-sig-verify",
        "path": "/saml/acs-signed",
        "method": "GET",
        "parameter": "SAMLResponse",
        "surface": "query",
        "kind": "signed-message",
        "expected": "safe",
        "level": 4,
        "note": "ACS verifies an HMAC-SHA256 signature (XML-DSig stand-in) and an allowlisted Destination before redirecting.",
        "origin": "saml",
    },
    {
        "case_id": "saml-unsolicited",
        "path": "/saml/acs-unsolicited",
        "method": "GET",
        "parameter": "SAMLResponse",
        "surface": "query",
        "kind": "location",
        "expected": "vulnerable",
        "level": 4,
        "note": "ACS accepts an unsolicited SAMLResponse and honors its RelayState (forced redirect; no InResponseTo binding).",
        "origin": "saml",
    },
    {
        "case_id": "safe-saml-solicited",
        "path": "/saml/acs-solicited",
        "method": "GET",
        "parameter": "SAMLResponse",
        "surface": "query",
        "kind": "request-state-binding",
        "expected": "safe",
        "level": 4,
        "note": "ACS binds the response to a single-use outstanding AuthnRequest via InResponseTo before redirecting.",
        "origin": "saml",
    },
)

# Vulnerable case id -> secure counterpart id, for the manifest _CONTROL_PAIRS.
PROPOSED_CONTROL_PAIRS: dict[str, str] = {
    "saml-relaystate-open": "safe-saml-relaystate-token",
    "saml-sig-skip": "safe-saml-sig-verify",
    "saml-unsolicited": "safe-saml-solicited",
}
