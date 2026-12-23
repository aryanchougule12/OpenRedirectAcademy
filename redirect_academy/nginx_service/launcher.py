"""Render and launch a loopback-only nginx fixture for the redirect lab.

The configuration template lives next to this module. ``render_config`` writes a
concrete ``nginx.conf`` into a caller-provided prefix directory (temp/pid/log
paths all stay under that prefix), which lets tests run their own private nginx
instance via ``nginx -p <prefix> -c <conf>`` without touching the system service.
"""

from __future__ import annotations

import os
from pathlib import Path

DEFAULT_NGINX_BINARY = "/usr/sbin/nginx"
TEMPLATE_PATH = Path(__file__).resolve().parent / "nginx.conf.template"


def render_config(
    prefix: Path,
    *,
    port: int = 8189,
    listen_addr: str = "127.0.0.1",
    portal_host: str = "127.0.0.1",
    portal_port: int = 8181,
) -> Path:
    """Render the config template into ``prefix`` and return the conf path.

    ``prefix`` is created if needed and becomes nginx's base directory. All
    writable paths (pid, error log, temp dirs) resolve beneath it so the fixture
    never writes outside its sandbox. ``listen_addr`` defaults to loopback for
    the test fixture; container images pass ``0.0.0.0`` and publish only on the
    host's 127.0.0.1 interface.
    """
    prefix = prefix.resolve()
    prefix.mkdir(parents=True, exist_ok=True)
    # nginx opens a default logs/ path very early on some builds; pre-create it.
    (prefix / "logs").mkdir(exist_ok=True)

    template = TEMPLATE_PATH.read_text(encoding="utf-8")
    rendered = (
        template.replace("__PREFIX__", str(prefix))
        .replace("__LISTEN_ADDR__", listen_addr)
        .replace("__PORT__", str(port))
        .replace("__PORTAL_HOST__", portal_host)
        .replace("__PORTAL_PORT__", str(portal_port))
    )
    conf_path = prefix / "nginx.conf"
    conf_path.write_text(rendered, encoding="utf-8")
    return conf_path


def nginx_binary() -> str:
    """Resolve the nginx binary, honouring NGINX_BINARY for container images."""
    return os.environ.get("NGINX_BINARY", DEFAULT_NGINX_BINARY)
