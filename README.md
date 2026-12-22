# Open Redirect Academy

A local training lab and independent ground-truth corpus for open-redirect research and scanner evaluation.

**Status:** v0.4.0 working candidate. This is not a final release until the full release-gate workflow passes.

## Included

- Multi-origin Python services and constrained internal-fetch preview.
- Node.js and Java parser-differential fixtures.
- ASP.NET Core and Spring Boot runtime-backed exercises.
- 105 labelled cases: 61 vulnerable and 44 secure controls.
- Independent scanner evaluator and local guided-learning interface.
- Docker Compose, CI workflows, release-gate runner and validation documentation.

## Safety

Services are designed for local use and bind/publish to loopback by default. The internal fetch preview is limited to configured lab services and validates every redirect hop. OAuth/OIDC/SAML examples use synthetic markers and document their simulation limits. Use only in authorized environments.

## Quick start

```bash
python -m pip install -e '.[dev,browser]'
python -m playwright install chromium
python -m pytest -q
```

For Docker Compose, run `docker compose up --build`.

See [docs/GITHUB_SETUP.md](docs/GITHUB_SETUP.md), [docs/PROJECT_STATUS.md](docs/PROJECT_STATUS.md), [docs/VALIDATION_PROTOCOL.md](docs/VALIDATION_PROTOCOL.md), and [docs/TEST_MATRIX.md](docs/TEST_MATRIX.md).

Open Redirect Academy is independent from Redirectible: this repository contains the target lab and ground truth, not the scanner.
