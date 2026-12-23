# Contributing

1. Keep every intentionally vulnerable route local-only and synthetic.
2. Add every new target to `redirect_academy/manifest.py` and add a regression test that reproduces its declared behaviour.
3. Every new vulnerability family should have a safe control where practical.
4. Browser-required behaviours must have Playwright tests; do not infer browser execution from response reflection alone.
5. Any server-side fetch feature must validate the initial URL and every redirect hop against the loopback service/port allowlist.
6. Do not add real credentials, tokens, third-party targets, or public listener defaults.
7. Run `ruff check .` and `pytest -q` before opening a pull request.
