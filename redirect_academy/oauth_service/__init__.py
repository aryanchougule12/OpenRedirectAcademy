"""Standalone synthetic OAuth2/OIDC authorization server for the lab.

Kept separate from ``redirect_academy.idp`` so the authorization-code flow and
its redirect_uri / post_logout_redirect_uri validation can be studied in
isolation. Import the ASGI app as ``redirect_academy.oauth_service.app``.
"""

from __future__ import annotations

from .app import app, create_app, s256_challenge

__all__ = ["app", "create_app", "s256_challenge"]
