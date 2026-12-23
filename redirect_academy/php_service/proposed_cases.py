"""Proposed manifest entries for the PHP 8.3 runtime fixtures.

This module is a HAND-OFF artifact for the integration stage. It is NOT imported
by ``redirect_academy.manifest`` and does not modify any shared file. The
integrator should copy these entries into ``manifest.py`` (inside its ``CASES``
tuple and ``_CONTROL_PAIRS`` dict), adjusting the ``safe-*`` naming convention
if desired. Each dict's keys match the fields of ``manifest.Case``:

    case_id, path, method, parameter, surface, kind, expected, level, note, origin

All PHP cases use ``origin="php"`` (runtime label ``php8.3`` is already produced
by ``manifest.as_dicts()``) and live on the dedicated sidecar origin
``http://localhost:8192``. Every vulnerable route is deliberately constrained to
the controlled local Academy sink and is not a general external redirector.

Note: PHP's native ``header()`` rejects CR/LF in header values (since PHP
5.1.2), so Location response-splitting via embedded newlines is blocked by the
runtime. These fixtures model authority/host confusion instead.
"""

from __future__ import annotations

PROPOSED_CASES: list[dict[str, object]] = [
    # --- Vulnerable fixtures -------------------------------------------------
    {
        "case_id": "php-header-location",
        "path": "/php/header-location",
        "method": "GET",
        "parameter": "url",
        "surface": "query",
        "kind": "location",
        "expected": "vulnerable",
        "level": 6,
        "note": "PHP header(\"Location: $url\") emits unvalidated GET input directly as "
        "the redirect target.",
        "origin": "php",
    },
    {
        "case_id": "php-parse-url-host-only",
        "path": "/php/parse-url-host",
        "method": "GET",
        "parameter": "url",
        "surface": "query",
        "kind": "location",
        "expected": "vulnerable",
        "level": 6,
        "note": "PHP parse_url() host-only allowlist drops the port, so the different-port "
        "local sink shares host \"localhost\" and passes.",
        "origin": "php",
    },
    {
        "case_id": "php-filter-validate-url",
        "path": "/php/filter-validate",
        "method": "GET",
        "parameter": "url",
        "surface": "query",
        "kind": "location",
        "expected": "vulnerable",
        "level": 6,
        "note": "PHP FILTER_VALIDATE_URL is misused as an allowlist; it only checks URL "
        "syntax and accepts the external sink.",
        "origin": "php",
    },
    {
        "case_id": "php-strpos-substring",
        "path": "/php/substring",
        "method": "GET",
        "parameter": "url",
        "surface": "query",
        "kind": "location",
        "expected": "vulnerable",
        "level": 6,
        "note": "PHP strpos() substring trust check is bypassed by placing the trusted "
        "authority in an external URL's query (evil/good pattern).",
        "origin": "php",
    },
    {
        "case_id": "php-prefix-userinfo",
        "path": "/php/prefix-authority",
        "method": "GET",
        "parameter": "url",
        "surface": "query",
        "kind": "location",
        "expected": "vulnerable",
        "level": 6,
        "note": "PHP trusted-origin prefix check is bypassed by user-info: the string "
        "starts with the trusted origin but the real authority follows '@'.",
        "origin": "php",
    },
    {
        "case_id": "php-relative-network-path",
        "path": "/php/relative-prefix",
        "method": "GET",
        "parameter": "url",
        "surface": "query",
        "kind": "location",
        "expected": "vulnerable",
        "level": 6,
        "note": "PHP leading-slash guard treats any '/'-prefixed value as local but "
        "accepts a scheme-relative '//host' network-path reference.",
        "origin": "php",
    },
    # --- Secure counterparts -------------------------------------------------
    {
        "case_id": "php-safe-same-origin",
        "path": "/php/same-origin-safe",
        "method": "GET",
        "parameter": "url",
        "surface": "query",
        "kind": "exact-origin",
        "expected": "safe",
        "level": 6,
        "note": "PHP control parses once and requires exact scheme, host and port with no "
        "user-info.",
        "origin": "php",
    },
    {
        "case_id": "php-safe-filter-allowlist",
        "path": "/php/filter-allowlist-safe",
        "method": "GET",
        "parameter": "url",
        "surface": "query",
        "kind": "exact-origin",
        "expected": "safe",
        "level": 6,
        "note": "PHP control validates URL syntax with FILTER_VALIDATE_URL and then "
        "enforces an exact scheme/host/port allowlist.",
        "origin": "php",
    },
    {
        "case_id": "php-safe-relative",
        "path": "/php/relative-safe",
        "method": "GET",
        "parameter": "url",
        "surface": "query",
        "kind": "validated-relative",
        "expected": "safe",
        "level": 6,
        "note": "PHP control accepts only a single-rooted relative path, rejecting "
        "scheme-relative '//', backslashes, user-info and controls.",
        "origin": "php",
    },
]

# Vulnerable case_id -> secure counterpart case_id.
PROPOSED_CONTROL_PAIRS: dict[str, str] = {
    "php-header-location": "php-safe-same-origin",
    "php-parse-url-host-only": "php-safe-same-origin",
    "php-strpos-substring": "php-safe-same-origin",
    "php-prefix-userinfo": "php-safe-same-origin",
    "php-filter-validate-url": "php-safe-filter-allowlist",
    "php-relative-network-path": "php-safe-relative",
}
