"""Shared lab configuration.

The defaults deliberately bind to loopback. Docker may set LAB_BIND=0.0.0.0
inside its private container network; docker-compose publishes each service
only on the host's 127.0.0.1 interface.
"""

from __future__ import annotations

import os

BIND_HOST = os.getenv("LAB_BIND", "127.0.0.1")
PORTAL_PORT = int(os.getenv("PORTAL_PORT", "8181"))
IDP_PORT = int(os.getenv("IDP_PORT", "8182"))
ATTACKER_PORT = int(os.getenv("ATTACKER_PORT", "8183"))
INTERNAL_PORT = int(os.getenv("INTERNAL_PORT", "8184"))
NODE_PORT = int(os.getenv("NODE_PORT", "8185"))
JAVA_PORT = int(os.getenv("JAVA_PORT", "8186"))
ASPNET_PORT = int(os.getenv("ASPNET_PORT", "8187"))
SPRING_PORT = int(os.getenv("SPRING_PORT", "8188"))
# Expansion runtimes (reverse proxies and additional language runtimes).
NGINX_PORT = int(os.getenv("NGINX_PORT", "8189"))
APACHE_PORT = int(os.getenv("APACHE_PORT", "8190"))
GO_PORT = int(os.getenv("GO_PORT", "8191"))
PHP_PORT = int(os.getenv("PHP_PORT", "8192"))
SAML_PORT = int(os.getenv("SAML_PORT", "8193"))

PORTAL_ORIGIN = f"http://localhost:{PORTAL_PORT}"
IDP_ORIGIN = f"http://localhost:{IDP_PORT}"
ATTACKER_ORIGIN = f"http://localhost:{ATTACKER_PORT}"
INTERNAL_ORIGIN = f"http://localhost:{INTERNAL_PORT}"
NODE_ORIGIN = f"http://localhost:{NODE_PORT}"
JAVA_ORIGIN = f"http://localhost:{JAVA_PORT}"
ASPNET_ORIGIN = f"http://localhost:{ASPNET_PORT}"
SPRING_ORIGIN = f"http://localhost:{SPRING_PORT}"
NGINX_ORIGIN = f"http://localhost:{NGINX_PORT}"
APACHE_ORIGIN = f"http://localhost:{APACHE_PORT}"
GO_ORIGIN = f"http://localhost:{GO_PORT}"
PHP_ORIGIN = f"http://localhost:{PHP_PORT}"
SAML_ORIGIN = f"http://localhost:{SAML_PORT}"

SERVICE_PORTS = {PORTAL_PORT, IDP_PORT, ATTACKER_PORT, INTERNAL_PORT}
