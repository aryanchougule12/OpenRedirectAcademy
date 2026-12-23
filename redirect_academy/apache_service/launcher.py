"""Render the fixture config and exec a foreground ``apache2``.

Used by the container image and handy for manual runs:

    python -m redirect_academy.apache_service.launcher

Configuration is read from the environment so the same entrypoint works in the
compose network and on loopback:

    APACHE_BIND      bind address              (default 127.0.0.1)
    APACHE_PORT      listen port               (default 8190)
    APACHE_ORIGIN    public origin for links   (default http://localhost:8190)
    PORTAL_BACKEND   portal base URL to proxy  (default http://127.0.0.1:8181)
    APACHE_BINARY    apache2/httpd binary      (default autodetected)
    APACHE_SERVER_ROOT  ServerRoot dir         (default a fresh tempdir)
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

from .conf import find_modules_dir, pick_mpm_module, render_config


def _binary() -> str:
    override = os.getenv("APACHE_BINARY")
    if override:
        return override
    for candidate in ("/usr/sbin/apache2", "/usr/sbin/httpd"):
        if Path(candidate).exists():
            return candidate
    import shutil

    found = shutil.which("apache2") or shutil.which("httpd")
    if found is None:
        raise SystemExit("apache2/httpd binary not found")
    return found


def main() -> None:
    bind = os.getenv("APACHE_BIND", "127.0.0.1")
    port = int(os.getenv("APACHE_PORT", "8190"))
    apache_origin = os.getenv("APACHE_ORIGIN", f"http://localhost:{port}")
    portal_backend = os.getenv("PORTAL_BACKEND", "http://127.0.0.1:8181")

    modules_dir = find_modules_dir()
    if modules_dir is None:
        raise SystemExit("Could not locate the Apache modules directory")
    mpm = pick_mpm_module(modules_dir)
    if mpm is None:
        raise SystemExit("No Apache MPM module available")

    server_root = Path(os.getenv("APACHE_SERVER_ROOT") or tempfile.mkdtemp(prefix="academy-apache-"))
    (server_root / "logs").mkdir(parents=True, exist_ok=True)
    (server_root / "health.json").write_text('{"service": "apache-redirect-fixture", "status": "ok"}\n')

    run_user = os.getenv("APACHE_RUN_USER")
    run_group = os.getenv("APACHE_RUN_GROUP")
    if os.geteuid() == 0 and not run_user:
        run_user = run_group = "www-data"

    # When Apache drops privileges it must traverse/read the ServerRoot and
    # write its logs and pid file there.
    if run_user is not None:
        os.chmod(server_root, 0o755)
        os.chmod(server_root / "logs", 0o777)
        os.chmod(server_root / "health.json", 0o644)

    conf_text = render_config(
        server_root=str(server_root),
        pid_file=str(server_root / "httpd.pid"),
        error_log="/proc/self/fd/2",
        bind=bind,
        port=port,
        apache_origin=apache_origin,
        portal_backend=portal_backend,
        modules_dir=modules_dir,
        mpm_module=mpm,
        run_user=run_user,
        run_group=run_group,
    )
    conf_path = server_root / "httpd.conf"
    conf_path.write_text(conf_text)

    os.execv(
        _binary(),
        [_binary(), "-d", str(server_root), "-f", str(conf_path), "-DFOREGROUND"],
    )


if __name__ == "__main__":
    main()
