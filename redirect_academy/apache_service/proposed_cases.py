"""Proposed manifest entries for the Apache httpd 2.4 redirect fixture.

These are delivered as data (not wired into ``redirect_academy.manifest``) so the
integration stage can append them inside its own marker block. Each dict matches
the field order of ``redirect_academy.manifest.Case``:

    case_id, path, method, parameter, surface, kind, expected, level, note, origin

Every ``case_id`` is prefixed ``apache-`` and every case uses ``origin="apache"``
(runtime label ``apache2.4``). ``PROPOSED_CONTROL_PAIRS`` maps each vulnerable
case to its secure counterpart.
"""

from __future__ import annotations

PROPOSED_CASES: list[dict[str, object]] = [
    # (a) mod_rewrite [R] reflecting a captured query parameter.
    {
        "case_id": "apache-rewrite-query-reflect",
        "path": "/go",
        "method": "GET",
        "parameter": "u",
        "surface": "query",
        "kind": "location",
        "expected": "vulnerable",
        "level": 1,
        "note": "Apache mod_rewrite [R] reflects the captured ?u= query value straight into an external Location.",
        "origin": "apache",
    },
    {
        "case_id": "apache-rewrite-query-allowlist",
        "path": "/go-safe",
        "method": "GET",
        "parameter": "u",
        "surface": "query",
        "kind": "exact-origin-or-relative",
        "expected": "safe",
        "level": 1,
        "note": "RewriteCond honours only an allowlisted same-origin ?u= value and otherwise falls back to a fixed dashboard route.",
        "origin": "apache",
    },
    # (b) mod_alias RedirectMatch reflecting a captured path group.
    {
        "case_id": "apache-redirectmatch-reflect",
        "path": "/alias/{destination}",
        "method": "GET",
        "parameter": None,
        "surface": "path",
        "kind": "location",
        "expected": "vulnerable",
        "level": 2,
        "note": "mod_alias RedirectMatch reflects a captured absolute URL from the path (MergeSlashes off preserves the // authority).",
        "origin": "apache",
    },
    {
        "case_id": "apache-redirectmatch-fixed",
        "path": "/alias-safe/{destination}",
        "method": "GET",
        "parameter": None,
        "surface": "path",
        "kind": "fixed",
        "expected": "safe",
        "level": 2,
        "note": "RedirectMatch always targets a fixed same-origin route and ignores the captured path input.",
        "origin": "apache",
    },
    # (c) mod_proxy forwarding the client Host to a backend that reflects it.
    {
        "case_id": "apache-proxy-preserve-host",
        "path": "/proxy/host",
        "method": "GET",
        "parameter": None,
        "surface": "Host",
        "kind": "location",
        "expected": "vulnerable",
        "level": 3,
        "note": "ProxyPreserveHost On forwards the attacker-controlled Host to the portal backend, which builds its Location from it.",
        "origin": "apache",
    },
    {
        "case_id": "apache-proxy-fixed-host",
        "path": "/proxy/host-safe",
        "method": "GET",
        "parameter": None,
        "surface": "Host",
        "kind": "fixed",
        "expected": "safe",
        "level": 3,
        "note": "Default ProxyPreserveHost Off makes the backend see its own host, so the reflected Location cannot reach the sink.",
        "origin": "apache",
    },
    # (c) mod_proxy forwarding X-Forwarded-Host derived from the client Host.
    {
        "case_id": "apache-proxy-forwarded-host",
        "path": "/proxy/header",
        "method": "GET",
        "parameter": None,
        "surface": "X-Forwarded-Host",
        "kind": "location",
        "expected": "vulnerable",
        "level": 3,
        "note": "Default ProxyAddHeaders On sets X-Forwarded-Host from the client Host; the portal backend trusts it to build an absolute redirect.",
        "origin": "apache",
    },
    {
        "case_id": "apache-proxy-pinned-forwarded-host",
        "path": "/proxy/header-safe",
        "method": "GET",
        "parameter": None,
        "surface": "X-Forwarded-Host",
        "kind": "fixed",
        "expected": "safe",
        "level": 3,
        "note": "ProxyAddHeaders Off with RequestHeader unset/set pins X-Forwarded-Host to the Apache origin before proxying.",
        "origin": "apache",
    },
    # (d) AllowEncodedSlashes normalization quirk.
    {
        "case_id": "apache-encoded-slash-passthrough",
        "path": "/enc/{destination}",
        "method": "GET",
        "parameter": None,
        "surface": "path",
        "kind": "location",
        "expected": "vulnerable",
        "level": 3,
        "note": "AllowEncodedSlashes NoDecode lets an encoded absolute URL survive into the reflecting proxy backend path.",
        "origin": "apache",
    },
    {
        "case_id": "apache-encoded-slash-rejected",
        "path": "/enc-safe/{destination}",
        "method": "GET",
        "parameter": None,
        "surface": "path",
        "kind": "reject",
        "expected": "safe",
        "level": 3,
        "note": "A mod_rewrite guard rejects encoded slash/backslash/colon with 400 before the request can reach the reflecting backend.",
        "origin": "apache",
    },
]

PROPOSED_CONTROL_PAIRS: dict[str, str] = {
    "apache-rewrite-query-reflect": "apache-rewrite-query-allowlist",
    "apache-redirectmatch-reflect": "apache-redirectmatch-fixed",
    "apache-proxy-preserve-host": "apache-proxy-fixed-host",
    "apache-proxy-forwarded-host": "apache-proxy-pinned-forwarded-host",
    "apache-encoded-slash-passthrough": "apache-encoded-slash-rejected",
}
