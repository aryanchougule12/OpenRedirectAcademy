"""Heuristic mapping from a generic scanner finding to an Academy ``case_id``.

The mapping is intentionally scanner-agnostic. It consumes the normalized
finding shape defined in :mod:`redirect_academy.scanner_adapter.schema` and
scores every manifest case against it using four robust signals:

* **origin** - the finding URL host/port resolved against the lab's configured
  service ports (see :mod:`redirect_academy.config`);
* **path** - template-aware path equality (``{segment}`` and
  ``{segment:path}`` placeholders in manifest routes act as wildcards);
* **method** - case-insensitive HTTP method equality (a hard filter);
* **parameter / injection point** - the query, form, JSON, header, cookie or
  path location the scanner reported, compared against the location implied by
  each manifest case.

Query markers that are baked into a manifest route (for example
``/logout?mode=secure``) disambiguate otherwise-identical safe/vulnerable
siblings: a case that carries a marker is rejected unless the finding supplies
it, and is preferred when the finding does supply it.

Nothing here is specialized to any particular scanner product.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qs, urlsplit

from ..config import (
    APACHE_PORT,
    ASPNET_PORT,
    GO_PORT,
    IDP_PORT,
    JAVA_PORT,
    NGINX_PORT,
    NODE_PORT,
    PHP_PORT,
    PORTAL_PORT,
    SAML_PORT,
    SPRING_PORT,
)
from ..manifest import CASES, Case

# Reverse map from a configured loopback port to the manifest ``origin`` label.
PORT_TO_ORIGIN: dict[int, str] = {
    PORTAL_PORT: "portal",
    IDP_PORT: "idp",
    NODE_PORT: "node",
    JAVA_PORT: "java",
    ASPNET_PORT: "aspnet",
    SPRING_PORT: "spring",
    NGINX_PORT: "nginx",
    APACHE_PORT: "apache",
    GO_PORT: "go",
    PHP_PORT: "php",
    SAML_PORT: "saml",
}

_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1", "[::1]"}

# Surfaces whose injection location is a request/response header.
_HEADER_SURFACES = {"Host", "Referer", "Forwarded", "X-Forwarded-Host", "X-Original-URL"}

# Surfaces that carry no named parameter (the injection is positional or
# browser-side), so a missing finding parameter must not block the match.
_PARAMLESS_SURFACES = {
    "path",
    "fragment-to-dom",
    "referrer-to-dom",
    "window-name-to-dom",
    "postmessage-to-dom",
}

_ALIAS_PARAMS = ("next", "returnTo", "destination", "callback", "goto", "target", "out")


@dataclass(frozen=True, slots=True)
class MappingResult:
    """Outcome of mapping a single finding."""

    mapped: bool
    case_id: str | None
    expected: str | None
    reason: str
    score: int = 0
    candidates: tuple[str, ...] = ()


def _normalize_param(name: str | None) -> str | None:
    if name is None:
        return None
    return name.strip().lower().replace("[]", "")


def resolve_origin(host: str | None, port: int | None) -> str | None:
    """Resolve a URL host/port to a manifest origin label, or ``None``."""
    if host is None:
        return None
    if host.lower() not in _LOOPBACK_HOSTS:
        # A non-loopback authority cannot be an in-lab origin.
        return None
    if port is None:
        return None
    return PORT_TO_ORIGIN.get(port)


def _split_route(path: str) -> tuple[list[str], dict[str, str]]:
    """Split a manifest route into path segments and any embedded query marker."""
    raw_path, _, raw_query = path.partition("?")
    segments = [seg for seg in raw_path.split("/") if seg != ""]
    marker: dict[str, str] = {}
    if raw_query:
        for pair in parse_qs(raw_query, keep_blank_values=True).items():
            marker[pair[0]] = pair[1][0] if pair[1] else ""
    return segments, marker


def _path_matches(route_segments: list[str], url_segments: list[str]) -> tuple[bool, bool]:
    """Return ``(matched, is_exact)`` for a route against concrete URL segments.

    ``{name}`` matches exactly one segment; ``{name:path}`` matches one or more
    trailing segments. ``is_exact`` is only true when no placeholder was used.
    """
    exact = True
    r_index = 0
    u_index = 0
    while r_index < len(route_segments):
        seg = route_segments[r_index]
        if seg.startswith("{") and seg.endswith("}"):
            exact = False
            if seg.endswith(":path}"):
                # Greedy: consume all remaining URL segments for a path converter.
                if u_index >= len(url_segments):
                    return False, False
                return True, False
            if u_index >= len(url_segments):
                return False, False
            r_index += 1
            u_index += 1
            continue
        if u_index >= len(url_segments) or url_segments[u_index] != seg:
            return False, False
        r_index += 1
        u_index += 1
    matched = u_index == len(url_segments)
    return matched, (matched and exact)


def _case_param_tokens(case: Case) -> tuple[set[str], bool]:
    """Return accepted normalized parameter tokens and whether a param is required."""
    tokens: set[str] = set()
    if case.parameter:
        token = _normalize_param(case.parameter)
        if token:
            tokens.add(token)
    surface = case.surface
    if surface in _HEADER_SURFACES:
        tokens.add(surface.lower())
    elif surface.startswith("cookie:"):
        tokens.add(surface.split(":", 1)[1].strip().lower())
    elif surface == "oauth-authorization":
        tokens.add("redirect_uri")
    elif surface == "oidc-logout":
        tokens.add("post_logout_redirect_uri")
    elif surface == "query-aliases":
        tokens.update(_normalize_param(alias) for alias in _ALIAS_PARAMS if alias)

    required = bool(tokens) and surface not in _PARAMLESS_SURFACES
    return {t for t in tokens if t}, required


def _finding_param_tokens(finding: dict[str, Any]) -> set[str]:
    tokens: set[str] = set()
    param = _normalize_param(finding.get("parameter"))
    if param:
        tokens.add(param)
    # Header/cookie findings often report the location only via injection_point
    # plus a header/cookie name carried in the parameter field; both are folded
    # into ``param`` above. Nothing else to add here.
    return tokens


def _score_case(
    case: Case,
    *,
    url_segments: list[str],
    method: str,
    origin: str | None,
    query_keys: dict[str, str],
    finding_params: set[str],
) -> int | None:
    """Score one manifest case against a finding; ``None`` means disqualified."""
    if case.method.upper() != method.upper():
        return None

    route_segments, marker = _split_route(case.path)
    matched, exact = _path_matches(route_segments, url_segments)
    if not matched:
        return None

    # Embedded query marker (e.g. mode=secure) must be satisfied if present.
    if marker:
        for key, value in marker.items():
            if query_keys.get(key) != value:
                return None

    score = 0
    if origin is not None:
        if case.origin == origin:
            score += 4
        else:
            return None  # Resolved origin that contradicts the case: reject.
    score += 3 if exact else 1
    if marker:
        score += 2

    tokens, required = _case_param_tokens(case)
    if tokens and finding_params:
        if tokens & finding_params:
            score += 3
        elif required:
            return None  # Named parameter is required but does not match.
        else:
            score += 1
    elif required and not finding_params:
        # The case needs a named parameter but the finding supplied none.
        return None
    else:
        score += 1
    return score


def map_finding(finding: dict[str, Any]) -> MappingResult:
    """Map one normalized finding to the single best manifest case."""
    url = finding.get("url") or ""
    split = urlsplit(url)
    host = split.hostname
    port = split.port
    origin = resolve_origin(host, port)
    url_segments = [seg for seg in split.path.split("/") if seg != ""]
    method = str(finding.get("method") or "GET")
    query_keys = {
        key: (values[0] if values else "")
        for key, values in parse_qs(split.query, keep_blank_values=True).items()
    }
    finding_params = _finding_param_tokens(finding)

    scored: list[tuple[int, Case]] = []
    for case in CASES:
        score = _score_case(
            case,
            url_segments=url_segments,
            method=method,
            origin=origin,
            query_keys=query_keys,
            finding_params=finding_params,
        )
        if score is not None:
            scored.append((score, case))

    if not scored:
        return MappingResult(
            mapped=False,
            case_id=None,
            expected=None,
            reason=f"no manifest case matches {method} {split.path or url!r}",
        )

    scored.sort(key=lambda item: item[0], reverse=True)
    best_score, best_case = scored[0]
    tied = [case.case_id for score, case in scored if score == best_score]
    if len(tied) > 1:
        return MappingResult(
            mapped=False,
            case_id=None,
            expected=None,
            reason=f"ambiguous match across {sorted(tied)}",
            score=best_score,
            candidates=tuple(sorted(tied)),
        )
    return MappingResult(
        mapped=True,
        case_id=best_case.case_id,
        expected=best_case.expected,
        reason="unique best match",
        score=best_score,
        candidates=(best_case.case_id,),
    )
