"""Hand-built, base64-encoded minimal SAMLResponse messages.

No external SAML library is used. We build a small ``<samlp:Response>`` document
by hand, base64-encode it (standard SAML HTTP-POST binding encoding) and parse a
handful of attributes back out with the standard library XML parser.

SYNTHETIC NOTE: this is a deliberately tiny subset of SAML. There is no real
assertion, no conditions/audience restriction, no encryption and no signature
*inside* the XML -- integrity is handled separately in :mod:`signing` as a
documented XML-DSig stand-in.
"""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass
from xml.etree.ElementTree import Element, ParseError, fromstring  # noqa: S405 - synthetic lab XML
from xml.sax.saxutils import quoteattr

_SAMLP = "urn:oasis:names:tc:SAML:2.0:protocol"
_SAML = "urn:oasis:names:tc:SAML:2.0:assertion"
_SUCCESS = "urn:oasis:names:tc:SAML:2.0:status:Success"


@dataclass(frozen=True, slots=True)
class ParsedResponse:
    in_response_to: str | None
    destination: str | None
    status_success: bool
    subject: str | None


def build_saml_response(
    *,
    destination: str,
    in_response_to: str | None = None,
    subject: str = "academy-user",
    status_success: bool = True,
    issuer: str = "http://localhost:8193/saml/idp",
) -> str:
    """Build a minimal SAMLResponse XML document and return it base64-encoded."""
    in_response_to_attr = (
        f" InResponseTo={quoteattr(in_response_to)}" if in_response_to is not None else ""
    )
    status_value = _SUCCESS if status_success else "urn:oasis:names:tc:SAML:2.0:status:Responder"
    xml = (
        f'<samlp:Response xmlns:samlp="{_SAMLP}" xmlns:saml="{_SAML}" '
        f'ID="_academy_resp" Version="2.0"'
        f"{in_response_to_attr} Destination={quoteattr(destination)}>"
        f"<saml:Issuer>{issuer}</saml:Issuer>"
        f'<samlp:Status><samlp:StatusCode Value="{status_value}"/></samlp:Status>'
        f'<saml:Assertion ID="_academy_assertion" Version="2.0">'
        f"<saml:Issuer>{issuer}</saml:Issuer>"
        f"<saml:Subject><saml:NameID>{subject}</saml:NameID></saml:Subject>"
        f"</saml:Assertion>"
        f"</samlp:Response>"
    )
    return base64.b64encode(xml.encode()).decode()


def parse_saml_response(saml_response_b64: str) -> ParsedResponse | None:
    """Decode and parse the handful of attributes the lab cares about.

    Returns ``None`` when the input is not decodable / well-formed XML. The
    standard-library parser does not expand external entities, which is adequate
    for this synthetic, size-bounded lab input.
    """
    try:
        raw = base64.b64decode(saml_response_b64, validate=True)
    except (ValueError, TypeError):
        return None
    # Bound input size and reject DTD/entity declarations before ElementTree
    # parses untrusted XML; internal entity expansion can otherwise consume
    # disproportionate CPU/memory even without external entity access.
    if len(raw) > 64 * 1024 or re.search(rb"<!\s*(?:DOCTYPE|ENTITY)\b", raw, re.IGNORECASE):
        return None
    try:
        root: Element = fromstring(raw)  # noqa: S314 - DTD/entity declarations rejected above
    except ParseError:
        return None

    status_success = False
    for status_code in root.iter(f"{{{_SAMLP}}}StatusCode"):
        if status_code.get("Value") == _SUCCESS:
            status_success = True
            break

    subject = None
    name_id = root.find(f".//{{{_SAML}}}NameID")
    if name_id is not None and name_id.text:
        subject = name_id.text

    return ParsedResponse(
        in_response_to=root.get("InResponseTo"),
        destination=root.get("Destination"),
        status_success=status_success,
        subject=subject,
    )
