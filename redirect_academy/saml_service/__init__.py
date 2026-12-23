"""Synthetic SAML-style SSO training service (RelayState open redirect).

Exposes the FastAPI ``app`` so the service can be launched with::

    python -m uvicorn redirect_academy.saml_service:app --host 127.0.0.1 --port 8193
"""

from __future__ import annotations

from .app import app

__all__ = ["app"]
