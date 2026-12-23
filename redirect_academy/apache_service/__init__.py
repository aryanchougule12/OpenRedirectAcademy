"""Real Apache httpd 2.4 reverse-proxy / redirect fixture for the Academy lab.

This package renders a self-contained ``httpd.conf`` and runs a dedicated
``apache2`` instance bound to loopback. Every deliberately vulnerable route is
constrained so that it can only redirect to the local Academy attacker sink
(``http://localhost:8183``) or the Apache origin itself; nothing here is a
general-purpose open redirector.
"""

from __future__ import annotations

from .conf import (
    REQUIRED_SO_MODULES,
    find_modules_dir,
    pick_mpm_module,
    render_config,
)

__all__ = [
    "REQUIRED_SO_MODULES",
    "find_modules_dir",
    "pick_mpm_module",
    "render_config",
]
