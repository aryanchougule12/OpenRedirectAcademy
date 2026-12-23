"""Input schema for the scanner-agnostic findings document and its validation.

The adapter accepts a generic JSON document that any open-redirect scanner can
be made to emit. The document is **not** tied to any specific product.

Top-level document::

    {
      "scanner": {"name": "<tool name>", "version": "<tool version>"},
      "run_id": "<optional run identifier>",
      "profile": "http-only" | "browser",   # optional; default "http-only"
      "findings": [ <finding>, ... ]
    }

Each finding::

    {
      "id": "<optional stable finding id>",
      "url": "http://localhost:8181/redirect/raw?url=...",   # required
      "method": "GET",                                       # default GET
      "parameter": "url",              # query/form/json name, or header/cookie name
      "injection_point": "query" | "form" | "json" | "header"
                         | "cookie" | "path" | "fragment" | "dom",   # optional
      "kind": "open-redirect",         # optional free-form evidence category
      "confidence": "confirmed" | "candidate",   # OR use the boolean below
      "confirmed": true,               # optional boolean alternative to confidence
      "request":  {"method": "GET", "url": "...", "headers": {...}, "body": "..."},
      "response": {"status": 302, "headers": {"Location": "..."}, "body": "..."},
      "redirect_chain": [ {"url": "...", "status": 302, "location": "..."} , ... ],
      "browser_evidence": {"navigated": true, "sink": "location.href",
                           "final_url": "..."},     # optional, browser profile only
      "evidence": "human-readable one-line summary"   # optional
    }

Only ``url`` is strictly required per finding. Confirmed-vs-candidate is derived
from ``confidence`` (string) or ``confirmed`` (boolean); when neither is given a
finding is treated conservatively as a *candidate*.
"""

from __future__ import annotations

from typing import Any

CONFIRMED = "confirmed"
CANDIDATE = "candidate"

_CONFIRMED_WORDS = {"confirmed", "high", "verified", "exploited"}
_CANDIDATE_WORDS = {"candidate", "potential", "tentative", "low", "medium", "possible"}

VALID_PROFILES = {"http-only", "browser"}


def classify_confidence(finding: dict[str, Any]) -> str:
    """Derive ``confirmed``/``candidate`` from a finding's confidence signals."""
    raw = finding.get("confidence")
    if isinstance(raw, str):
        word = raw.strip().lower()
        if word in _CONFIRMED_WORDS:
            return CONFIRMED
        if word in _CANDIDATE_WORDS:
            return CANDIDATE
    confirmed_flag = finding.get("confirmed")
    if isinstance(confirmed_flag, bool):
        return CONFIRMED if confirmed_flag else CANDIDATE
    return CANDIDATE


def validate_document(document: Any) -> dict[str, Any]:
    """Validate the top-level scanner document and return it unchanged.

    Raises :class:`ValueError` with a human-readable message on any schema
    violation so callers (CLI, tests) can surface a clean error.
    """
    if not isinstance(document, dict):
        raise ValueError("Scanner document must be a JSON object")

    findings = document.get("findings")
    if not isinstance(findings, list):
        raise ValueError("The 'findings' field must be a JSON array")

    profile = document.get("profile")
    if profile is not None and profile not in VALID_PROFILES:
        raise ValueError("profile must be either 'http-only' or 'browser'")

    scanner = document.get("scanner")
    if scanner is not None and not isinstance(scanner, dict):
        raise ValueError("The 'scanner' field must be a JSON object when present")

    for index, finding in enumerate(findings):
        if not isinstance(finding, dict):
            raise ValueError(f"Finding at index {index} must be a JSON object")
        url = finding.get("url")
        if not isinstance(url, str) or not url.strip():
            raise ValueError(f"Finding at index {index} must include a non-empty 'url'")
        method = finding.get("method")
        if method is not None and not isinstance(method, str):
            raise ValueError(f"Finding at index {index} has a non-string 'method'")
    return document


def scanner_label(document: dict[str, Any]) -> str | None:
    """Build a ``name@version`` tool label from the document's scanner block."""
    scanner = document.get("scanner")
    if not isinstance(scanner, dict):
        return None
    name = scanner.get("name")
    version = scanner.get("version")
    if not isinstance(name, str) or not name:
        return None
    if isinstance(version, str) and version:
        return f"{name}@{version}"
    return name
