"""HMAC-SHA256 message signing used as a *stand-in* for SAML XML-DSig.

IMPORTANT – SYNTHETIC SIMPLIFICATION
------------------------------------
Real SAML protects assertions with XML Digital Signatures (XML-DSig): the IdP
canonicalizes the XML (Exclusive C14N), digests it, and signs the digest with
an asymmetric key; the SP verifies the signature against the IdP's certificate.
Reproducing that faithfully requires XML canonicalization, certificate handling
and assertion encryption, which are well outside the scope of this training lab.

Instead this module uses a deterministic keyed HMAC over the *bytes we pass to
the browser* -- ``SAMLResponse || "|" || RelayState`` -- with a shared secret.
That is a real, verifiable integrity check (tampering is detected) and it is
enough to teach "the SP that skips verification accepts forged messages". It is
NOT XML canonicalization, NOT asymmetric signing, and NOT assertion encryption.
Do not copy this into a production SAML implementation.
"""

from __future__ import annotations

import hashlib
import hmac
import re

# Synthetic lab secret only. In real SAML the IdP signs with a private key and
# the SP verifies with the matching public certificate; no shared secret exists.
_SHARED_SECRET = b"academy-saml-demo-shared-secret-not-a-real-key"


def _message(saml_response_b64: str, relay_state: str) -> bytes:
    return f"{saml_response_b64}|{relay_state}".encode()


def sign(saml_response_b64: str, relay_state: str) -> str:
    """Return the hex HMAC-SHA256 over ``SAMLResponse || RelayState``."""
    return hmac.new(_SHARED_SECRET, _message(saml_response_b64, relay_state), hashlib.sha256).hexdigest()


def verify(saml_response_b64: str, relay_state: str, signature: str) -> bool:
    """Constant-time verification of a signature produced by :func:`sign`."""
    # compare_digest on str operands accepts ASCII only; reject malformed
    # signatures explicitly so untrusted Unicode input fails closed with False.
    if not isinstance(signature, str) or re.fullmatch(r"[0-9a-f]{64}", signature) is None:
        return False
    expected = sign(saml_response_b64, relay_state)
    return hmac.compare_digest(expected, signature)
