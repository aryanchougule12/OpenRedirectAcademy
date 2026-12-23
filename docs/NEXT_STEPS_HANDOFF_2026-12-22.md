# Open Redirect Academy — next-step handoff (2026-12-22)

## What changed in this pass

1. Added `scripts/release_gate.sh`, a strict local end-to-end release runner. It checks Python 3.11+, Node 22+, JDK 21+, Maven 3.9+, .NET 10, Docker Engine and Compose v2; installs the project development/browser extras; checks for Playwright Chromium; runs Ruff; builds ASP.NET Core and Spring Boot; runs non-browser and real-browser test suites; rejects skipped tests; builds a wheel; and executes `scripts/compose_smoke.sh`.
2. Added `docs/GITHUB_SETUP.md` with a safe, separate-repository setup procedure. It explicitly preserves the current bundle-based `origin` and must not target `aryanchougule12/redirectible`.
3. Updated `.github/workflows/ci.yml` with job timeouts, Maven/.NET version reporting, and retained wheel artifacts for both Python matrix versions.
4. Updated the README and project status documentation to expose the runbook.

## Verification from this working tree

| Check | Result |
|---|---|
| `python -m pytest -q` | 43 passed, 17 skipped |
| Python bytecode compilation | Passed |
| Node.js syntax check (Node 22.16.0) | Passed |
| Java parser compilation (OpenJDK 21.0.12) | Passed |
| Bash syntax for all lab scripts | Passed |
| CI and Compose YAML parse | Passed |
| ASP.NET project and Spring Maven XML parse | Passed |
| `git diff --check` | Passed |
| Wheel build without build isolation | Passed |
| Wheel installation outside checkout | Passed |
| Installed CLI manifest export | 105 unique cases: 61 vulnerable, 44 safe |

The 17 skips are environmental: 11 Chromium tests cannot navigate to local URLs under the managed browser policy; four framework fixture tests and two service checks skip because the .NET 10 SDK and Maven are not present.

The strict runner was invoked and reported the missing commands `mvn`, `dotnet`, and `docker`. Ruff is also unavailable. No claim is made that these checks passed. Docker Compose image builds, container health/restart, .NET and Spring compilation, Ruff, Python 3.11/3.12 CI, and unrestricted Chromium remain external release gates.

## What remains

1. Create a separate **private** GitHub repository named `open-redirect-academy` (unless there is a deliberate decision to make the lab public).
2. Follow `docs/GITHUB_SETUP.md` to commit the reviewed candidate and push it to that repository's initial `main` branch.
3. Inspect all GitHub Actions jobs and their logs. Confirm the Python matrix, Ruff, .NET, Spring, browser, and Docker Compose jobs all execute successfully without unexpected skips.
4. Only after those checks pass, decide whether to tag and publish v0.4.0.

## Git and publication state

- Package version remains `0.4.0`.
- Working tree changes are not committed.
- Existing `origin` remains `/mnt/data/open-redirect-academy-v0.4.0(1).bundle`.
- No push, tag, release, or repository creation was performed.
- Redirectible remains untouched.
