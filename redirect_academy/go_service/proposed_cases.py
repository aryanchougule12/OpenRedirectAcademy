"""Historical source notes for the Go net/http redirect fixture cases.

The live catalogue is maintained in the shared manifest. This module is not
imported by the application and its examples are not the authoritative cases.
Earlier integration instructions to append these entries are superseded by
current manifest and Compose wiring. The integrator originally appended entries to
``redirect_academy/manifest.py`` (the ``CASES`` tuple and ``_CONTROL_PAIRS``
dict). Nothing here edits a shared file.

Each dict in ``PROPOSED_CASES`` matches the field order of
``redirect_academy.manifest.Case``:
    case_id, path, method, parameter, surface, kind, expected, level, note, origin

All routes are served by the Go sidecar on ``http://localhost:8191`` (origin
``"go"``, runtime label ``go1.27``). Every vulnerable route is constrained to
the controlled Academy sink (``http://localhost:8183/collect``) and is not a
general external redirector.

Note on ``level``: 7 places the Go runtime family after the existing Spring
Boot family (level 6). The integrator may renumber to fit the final ordering;
``manifest.Case.difficulty`` maps any level >= 4 to "Hard".
"""

from __future__ import annotations

PROPOSED_CASES: list[dict[str, object]] = [
    # --- Vulnerable --------------------------------------------------------
    {
        "case_id": "go-http-redirect-open",
        "path": "/go/http-redirect",
        "method": "GET",
        "parameter": "next",
        "surface": "query",
        "kind": "location",
        "expected": "vulnerable",
        "level": 7,
        "note": (
            "Go http.Redirect receives unvalidated user input and emits it as "
            "the Location header."
        ),
        "origin": "go",
    },
    {
        "case_id": "go-parserequesturi-host-empty",
        "path": "/go/parse-request-uri",
        "method": "GET",
        "parameter": "next",
        "surface": "query",
        "kind": "location",
        "expected": "vulnerable",
        "level": 7,
        "note": (
            "url.ParseRequestURI reports an empty Host for a scheme-relative "
            "//host/path value, so a Host-based relative-path check treats the "
            "sink as a local path; url.Parse reads the authority."
        ),
        "origin": "go",
    },
    {
        "case_id": "go-prefix-userinfo",
        "path": "/go/prefix-authority",
        "method": "GET",
        "parameter": "next",
        "surface": "query",
        "kind": "location",
        "expected": "vulnerable",
        "level": 7,
        "note": (
            "Raw-string trusted-origin prefix check is bypassed by a userinfo "
            "component (http://good@sink/) that shifts the url.Parse authority "
            "to the sink."
        ),
        "origin": "go",
    },
    {
        "case_id": "go-host-only-port",
        "path": "/go/host-only",
        "method": "GET",
        "parameter": "next",
        "surface": "query",
        "kind": "location",
        "expected": "vulnerable",
        "level": 7,
        "note": (
            "Validation checks u.Hostname() but ignores u.Port(), so a different "
            "service on the same host (the sink port) is accepted."
        ),
        "origin": "go",
    },
    {
        "case_id": "go-backslash-relative",
        "path": "/go/relative-prefix",
        "method": "GET",
        "parameter": "next",
        "surface": "query",
        "kind": "location",
        "expected": "vulnerable",
        "level": 7,
        "note": (
            "Single-leading-slash relative-path guard is bypassed by a "
            "backslash: Go's net/url does not fold '/\\' to '//', but the "
            "browser normalizes it to a scheme-relative authority."
        ),
        "origin": "go",
    },
    # --- Secure counterparts ----------------------------------------------
    {
        "case_id": "safe-go-http-redirect",
        "path": "/go/http-redirect-safe",
        "method": "GET",
        "parameter": "next",
        "surface": "query",
        "kind": "validated-relative",
        "expected": "safe",
        "level": 7,
        "note": (
            "http.Redirect is used only after net/url validation accepts a clean "
            "same-origin relative path or the exact Go origin."
        ),
        "origin": "go",
    },
    {
        "case_id": "safe-go-parse-authority",
        "path": "/go/parse-request-uri-safe",
        "method": "GET",
        "parameter": "next",
        "surface": "query",
        "kind": "validated-relative",
        "expected": "safe",
        "level": 7,
        "note": (
            "Uses url.Parse (not ParseRequestURI), so a scheme-relative //host "
            "value is detected as an authority and rejected; only clean rooted "
            "relative paths are accepted."
        ),
        "origin": "go",
    },
    {
        "case_id": "safe-go-exact-origin",
        "path": "/go/exact-origin-safe",
        "method": "GET",
        "parameter": "next",
        "surface": "query",
        "kind": "exact-origin",
        "expected": "safe",
        "level": 7,
        "note": (
            "Parses the URL and requires exact scheme, host, port and no "
            "userinfo, rejecting the sink port and userinfo confusion."
        ),
        "origin": "go",
    },
    {
        "case_id": "safe-go-relative",
        "path": "/go/relative-safe",
        "method": "GET",
        "parameter": "next",
        "surface": "query",
        "kind": "validated-relative",
        "expected": "safe",
        "level": 7,
        "note": (
            "Rejects backslashes, control characters, any scheme or authority "
            "(including //host) and userinfo, then rebuilds a same-origin path."
        ),
        "origin": "go",
    },
]

# Vulnerable case id -> secure counterpart case id.
PROPOSED_CONTROL_PAIRS: dict[str, str] = {
    "go-http-redirect-open": "safe-go-http-redirect",
    "go-parserequesturi-host-empty": "safe-go-parse-authority",
    "go-prefix-userinfo": "safe-go-exact-origin",
    "go-host-only-port": "safe-go-exact-origin",
    "go-backslash-relative": "safe-go-relative",
}


if __name__ == "__main__":
    vuln = [c for c in PROPOSED_CASES if c["expected"] == "vulnerable"]
    safe = [c for c in PROPOSED_CASES if c["expected"] == "safe"]
    print(f"proposed cases: {len(PROPOSED_CASES)} total, {len(vuln)} vulnerable, {len(safe)} safe")
    assert {c["case_id"] for c in vuln} == set(PROPOSED_CONTROL_PAIRS)
    assert all(v in {c["case_id"] for c in safe} for v in PROPOSED_CONTROL_PAIRS.values())
    print("control pairs consistent")

