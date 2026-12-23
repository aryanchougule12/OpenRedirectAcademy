"""Proposed ground-truth additions for the standalone OAuth2/OIDC server.

These are NOT wired into ``redirect_academy.manifest`` by this module. They are
delivered here so the orchestrator can review and merge them at the integration
stage. Each dict matches the field order of ``manifest.Case``
(case_id, path, method, parameter, surface, kind, expected, level, note, origin).

The case_ids are deliberately distinct from the existing ``idp.py`` OAuth/OIDC
cases (``oauth-redirect-uri``, ``oidc-post-logout-prefix``,
``safe-oauth-exact``, ``safe-oidc-post-logout-exact``) so both can coexist.

All of these live on a NEW origin (the ``oauth_service`` app). ``origin="idp"``
is used because ``Case.origin`` has no dedicated ``oauth`` literal yet; the
integrator may prefer to add one. See INTEGRATION.md for mount/serve options.

Each vulnerable request selects a weak matcher with a ``match`` query param
(prefix | substring | wildcard); the existing manifest ``_request_recipe`` does
not model that extra dimension, so INTEGRATION.md documents it explicitly.
"""

from __future__ import annotations

PROPOSED_CASES: list[dict[str, object]] = [
    {
        "case_id": "oauth-redirect-uri-prefix",
        "path": "/authorize",
        "method": "GET",
        "parameter": "redirect_uri",
        "surface": "oauth-authorization",
        "kind": "location",
        "expected": "vulnerable",
        "level": 4,
        "note": (
            "Standalone OAuth server accepts any redirect_uri that is a raw "
            "string prefix of the trusted authority, leaking the code to "
            "app.academy.example.attacker.test (match=prefix)."
        ),
        "origin": "idp",
    },
    {
        "case_id": "oauth-redirect-uri-substring",
        "path": "/authorize",
        "method": "GET",
        "parameter": "redirect_uri",
        "surface": "oauth-authorization",
        "kind": "location",
        "expected": "vulnerable",
        "level": 4,
        "note": (
            "Standalone OAuth server accepts any redirect_uri containing the "
            "trusted host as a substring, leaking the code to login.attacker.test "
            "(match=substring)."
        ),
        "origin": "idp",
    },
    {
        "case_id": "oauth-redirect-uri-wildcard",
        "path": "/authorize",
        "method": "GET",
        "parameter": "redirect_uri",
        "surface": "oauth-authorization",
        "kind": "location",
        "expected": "vulnerable",
        "level": 4,
        "note": (
            "Standalone OAuth server host-suffix check has no label boundary, so "
            "evilacademy.example satisfies a rule meant for *.academy.example "
            "(match=wildcard)."
        ),
        "origin": "idp",
    },
    {
        "case_id": "oidc-post-logout-unvalidated",
        "path": "/logout",
        "method": "GET",
        "parameter": "post_logout_redirect_uri",
        "surface": "oidc-logout",
        "kind": "location",
        "expected": "vulnerable",
        "level": 4,
        "note": (
            "Standalone OIDC RP-initiated logout performs no validation of "
            "post_logout_redirect_uri and redirects to any absolute URL."
        ),
        "origin": "idp",
    },
    {
        "case_id": "safe-oauth-redirect-uri-exact",
        "path": "/authorize?mode=secure",
        "method": "GET",
        "parameter": "redirect_uri",
        "surface": "oauth-authorization",
        "kind": "exact-registered-uri",
        "expected": "safe",
        "level": 4,
        "note": (
            "Secure control: redirect_uri must exactly equal a pre-registered "
            "URI; all prefix/substring/wildcard attacker hosts are rejected with "
            "invalid_redirect_uri. state, nonce and S256 PKCE are also required."
        ),
        "origin": "idp",
    },
    {
        "case_id": "safe-oidc-post-logout-allowlist",
        "path": "/logout?mode=secure",
        "method": "GET",
        "parameter": "post_logout_redirect_uri",
        "surface": "oidc-logout",
        "kind": "exact-registered-uri",
        "expected": "safe",
        "level": 4,
        "note": (
            "Secure control: post_logout_redirect_uri must exactly match the "
            "registered allowlist; attacker hosts are rejected."
        ),
        "origin": "idp",
    },
]

# Vulnerable case id -> secure counterpart case id.
PROPOSED_CONTROL_PAIRS: dict[str, str] = {
    "oauth-redirect-uri-prefix": "safe-oauth-redirect-uri-exact",
    "oauth-redirect-uri-substring": "safe-oauth-redirect-uri-exact",
    "oauth-redirect-uri-wildcard": "safe-oauth-redirect-uri-exact",
    "oidc-post-logout-unvalidated": "safe-oidc-post-logout-allowlist",
}
