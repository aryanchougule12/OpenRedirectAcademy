"""Proposed ground-truth additions for the nginx 1.24 reverse-proxy fixtures.

The orchestrator integrates these into ``redirect_academy/manifest.py`` at
assembly time; this module intentionally does NOT edit the shared manifest.

Each dict mirrors the field names and semantics of the ``Case`` dataclass in
``redirect_academy/manifest.py`` exactly:

    case_id, path, method, parameter, surface, kind, expected, level, note, origin

``origin`` is always ``"nginx"`` (the manifest already maps that origin to the
``nginx1.24`` runtime label). All case_ids are unique and prefixed ``"nginx-"``.

Difficulty follows the manifest mapping (level 0 -> Easy, 1-2 -> Medium,
3 -> High, 4 -> Hard). Routes are served by the loopback nginx instance on
127.0.0.1:8189 (config: redirect_academy/nginx_service/nginx.conf.template).
"""

from __future__ import annotations

PROPOSED_CASES: list[dict[str, object]] = [
    # --- A. return 302 $arg_url ------------------------------------------------
    {
        "case_id": "nginx-return-arg",
        "path": "/nginx/redirect/arg",
        "method": "GET",
        "parameter": "url",
        "surface": "query",
        "kind": "location",
        "expected": "vulnerable",
        "level": 2,
        "note": (
            "nginx `return 302 $arg_url` writes the url query parameter straight "
            "into the Location header, so an absolute URL redirects off-site."
        ),
        "origin": "nginx",
    },
    {
        "case_id": "nginx-return-arg-safe",
        "path": "/nginx/redirect/arg-safe",
        "method": "GET",
        "parameter": "url",
        "surface": "query",
        "kind": "validated-relative",
        "expected": "safe",
        "level": 2,
        "note": (
            "A `map $arg_url` allowlist passes through only single-rooted "
            "same-origin paths and defaults every other value to a fixed "
            "/dashboard route."
        ),
        "origin": "nginx",
    },
    # --- B. rewrite ^ $arg_dest redirect --------------------------------------
    {
        "case_id": "nginx-rewrite-dest",
        "path": "/nginx/rewrite",
        "method": "GET",
        "parameter": "dest",
        "surface": "query",
        "kind": "location",
        "expected": "vulnerable",
        "level": 2,
        "note": (
            "nginx `rewrite ^ $arg_dest redirect` issues a 302 to the "
            "attacker-controlled dest query parameter."
        ),
        "origin": "nginx",
    },
    {
        "case_id": "nginx-rewrite-dest-safe",
        "path": "/nginx/rewrite-safe",
        "method": "GET",
        "parameter": "dest",
        "surface": "query",
        "kind": "validated-relative",
        "expected": "safe",
        "level": 2,
        "note": (
            "The rewrite target is drawn from a `map` that echoes only "
            "single-rooted same-origin paths and otherwise redirects to a fixed "
            "route."
        ),
        "origin": "nginx",
    },
    # --- C. reverse-proxy X-Forwarded-Host trust ------------------------------
    {
        "case_id": "nginx-proxy-forwarded-host",
        "path": "/nginx/proxy/forwarded-host",
        "method": "GET",
        "parameter": None,
        "surface": "X-Forwarded-Host",
        "kind": "location",
        "expected": "vulnerable",
        "level": 3,
        "note": (
            "The reverse proxy forwards the client X-Forwarded-Host to the portal "
            "backend, which builds an absolute Location from it."
        ),
        "origin": "nginx",
    },
    {
        "case_id": "nginx-proxy-forwarded-host-safe",
        "path": "/nginx/proxy/forwarded-host-safe",
        "method": "GET",
        "parameter": None,
        "surface": "X-Forwarded-Host",
        "kind": "fixed",
        "expected": "safe",
        "level": 3,
        "note": (
            "The reverse proxy pins the upstream Host and strips X-Forwarded-* so "
            "the backend ignores client-supplied authority headers."
        ),
        "origin": "nginx",
    },
    # --- D. canonical redirect trusting the client Host header ----------------
    {
        "case_id": "nginx-canonical-host",
        "path": "/nginx/canonical",
        "method": "GET",
        "parameter": None,
        "surface": "Host",
        "kind": "location",
        "expected": "vulnerable",
        "level": 3,
        "note": (
            "The classic `return 30x $scheme://$host...` canonical-redirect "
            "mistake: Location is built from the client Host header, so "
            "Host: evil.example yields an off-site redirect."
        ),
        "origin": "nginx",
    },
    {
        "case_id": "nginx-canonical-host-safe",
        "path": "/nginx/canonical-safe",
        "method": "GET",
        "parameter": None,
        "surface": "Host",
        "kind": "fixed",
        "expected": "safe",
        "level": 3,
        "note": (
            "The redirect authority is pinned to the fixed service origin, so the "
            "client Host header can no longer steer the redirect off-site."
        ),
        "origin": "nginx",
    },
]

PROPOSED_CONTROL_PAIRS: dict[str, str] = {
    "nginx-return-arg": "nginx-return-arg-safe",
    "nginx-rewrite-dest": "nginx-rewrite-dest-safe",
    "nginx-proxy-forwarded-host": "nginx-proxy-forwarded-host-safe",
    "nginx-canonical-host": "nginx-canonical-host-safe",
}
