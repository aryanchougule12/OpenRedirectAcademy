# Release-gate review — 2026-12-22

## Decision

**Do not tag or publish this as a release yet.** The local test and packaging checks pass, but the external runtime gates for Docker Compose, ASP.NET Core, Spring Boot, Ruff, the Python 3.11/3.12 matrix and unrestricted Chromium have not executed in this environment.

## Local checks executed

| Check | Result | Notes |
|---|---|---|
| `python -m pytest -q` | 43 passed, 17 skipped | 11 browser tests skip because managed Chromium blocks local HTTP navigation; 6 tests skip because .NET 10 SDK and Maven are unavailable. |
| Python compilation | Passed | `python -m compileall -q redirect_academy tests` |
| Shell syntax | Passed | `bash -n scripts/compose_smoke.sh scripts/scan_redirectible_smoke.sh` |
| CI and Compose YAML parsing | Passed | Parsed with PyYAML. |
| Framework project XML | Passed | ASP.NET Core `.csproj` and Spring Boot `pom.xml` parsed. |
| Compose port bindings | Passed | All published host ports are bound to `127.0.0.1`. |
| Diff whitespace check | Passed | `git diff --check` |
| Wheel build | Passed | Built with `pip wheel --no-build-isolation --no-deps`; isolated build dependency installation is unverified because outbound DNS/package-index access is blocked. |
| Installed-wheel manifest | Passed | Installed outside the checkout; CLI exports 105 unique cases (61 vulnerable, 44 safe). |
| Wheel contents | Passed | Contains Node, Java, ASP.NET Core and Spring Boot fixture sources and build metadata. |
| Node.js / Java integration | Passed | Node.js 22.16.0 and OpenJDK 21 are available; covered by the passing tests. |

## Checks blocked by the current environment

- Docker, Docker Compose and Podman are not installed; the Compose image build, container health checks, loopback publication and restart sequence have not run.
- The .NET SDK is not installed; ASP.NET Core compilation and live tests have not run.
- Maven is not installed; Spring Boot compilation and live tests have not run.
- Ruff is not installed. An attempted package installation failed because DNS/package-index access is unavailable; Ruff lint is therefore unverified.
- Only Python 3.13.5 is available locally; Python 3.11 and 3.12 matrix jobs remain unverified.
- The available Chromium environment blocks local HTTP navigation with `ERR_BLOCKED_BY_ADMINISTRATOR`; browser integration remains unverified here.

## GitHub Actions status

No Academy GitHub Actions run was started. The connected GitHub account exposes `aryanchougule12/redirectible`, but no Open Redirect Academy repository. This checkout's Git remote named `origin` points to a local bundle file, not a GitHub remote. The Academy changes must not be pushed to Redirectible because the two projects have separate purposes and repositories.

## Release checklist

1. Make the Academy checkout available in its own GitHub repository or another Docker-enabled CI environment.
2. Run the configured CI workflow and inspect the Python 3.11/3.12, Ruff, browser, .NET 10 and Spring Boot jobs.
3. Run `bash scripts/compose_smoke.sh` on a Docker-enabled host and fix any image, health-check, binding or restart failures.
4. Re-run the full test suite and rebuild/install the wheel from the final source tree.
5. Only after all required gates pass, bump the package version, create a release tag and publish the source and wheel.

The package version remains `0.4.0`; this tree is an uncommitted working candidate.
