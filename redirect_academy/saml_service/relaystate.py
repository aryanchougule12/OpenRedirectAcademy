"""Server-side state for the secure SAML controls.

Two pieces of state back the secure endpoints:

* an **opaque RelayState store**: the SP mints a random token that maps to an
  allowlisted local path, so the browser never carries an attacker-controllable
  URL. The secure ACS resolves the token server-side.
* an **outstanding request store** (``InResponseTo`` binding): the SP records
  the ``ID`` of each AuthnRequest it issues, and the secure ACS accepts a
  response only if its ``InResponseTo`` matches an outstanding (single-use)
  request.

State is in-process module-level, which is sufficient for the single-worker lab
service. It is reset per process start.
"""

from __future__ import annotations

import secrets

# Short, exact set of registered local destinations. Only relative same-origin
# paths are allowed; anything carrying a scheme or authority is rejected.
ALLOWLISTED_PATHS: frozenset[str] = frozenset({"/dashboard", "/account/home", "/welcome"})

_relay_tokens: dict[str, str] = {}
_outstanding_requests: set[str] = set()


def is_allowlisted(path: str) -> bool:
    return path in ALLOWLISTED_PATHS


def issue_relay_state(return_to: str) -> str:
    """Mint an opaque RelayState token mapped to an allowlisted local path.

    Raises ``ValueError`` if ``return_to`` is not on the allowlist.
    """
    if not is_allowlisted(return_to):
        raise ValueError("return_to is not an allowlisted local path")
    token = f"rs_{secrets.token_urlsafe(18)}"
    _relay_tokens[token] = return_to
    return token


def resolve_relay_state(token: str) -> str | None:
    """Resolve an opaque RelayState token to its allowlisted path, or ``None``."""
    return _relay_tokens.get(token)


def issue_request_id() -> str:
    """Record and return a new outstanding AuthnRequest id."""
    request_id = f"_req_{secrets.token_urlsafe(18)}"
    _outstanding_requests.add(request_id)
    return request_id


def consume_request_id(request_id: str | None) -> bool:
    """Return True and consume the id if it is a known outstanding request."""
    if request_id and request_id in _outstanding_requests:
        _outstanding_requests.discard(request_id)
        return True
    return False
