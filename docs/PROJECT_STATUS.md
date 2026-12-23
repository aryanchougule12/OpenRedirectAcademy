# Project status and remaining work

This is the working tree that started from the `v0.4.0` tag. The package version is
still `0.4.0`; these changes have not been committed or tagged as a new release.
The Academy remains a separate target and evidence corpus. It does not import,
run or contain Redirectible's scanner implementation.

## Implemented in this working tree

- Eight local services: four Python/FastAPI services, Node.js 22, Java 21,
  ASP.NET Core on .NET 10, and Spring Boot 4.2.1 sidecars. Host-published
  Compose ports bind to `127.0.0.1`.
- Server-side redirect-following fetch restrictions: explicit HTTP only,
  strict loopback/port allowlisting, URL authority checks and per-hop revalidation.
- A 105-case ground-truth catalogue: 61 intentionally vulnerable cases and 44
  safe controls. Every vulnerable case maps to a safe control. Case metadata
  includes root-cause family, runtime, browser requirement, evidence type and
  request recipe. The ASP.NET and Java host-only demonstrations are additionally
  constrained to the configured local sink port and reject user-info, so they
  demonstrate the missing application-origin port comparison without redirecting
  to arbitrary localhost services. HTTP parameter aliases and redirect status
  variants are grouped instead of counted as independent root causes.
- An offline evaluator that consumes case-labelled JSON findings and writes
  JSON or Markdown scorecards. It reports confirmed and candidate findings
  separately, groups metrics by difficulty/family/surface/runtime and excludes
  browser-required cases from HTTP-only denominators.
- A 19-exercise learner path across Levels 0–6, with progressive hints, request
  recipes, evidence checklists, topic filters, self-reported browser-local
  completion and remediation examples. It is curated separately from the
  evaluator manifest and does not publish expected labels.
- Runtime-backed Node.js legacy/WHATWG, Java 21 URI, ASP.NET Core .NET 10,
  and Spring Boot 4.2.1 redirect exercises, with local sink restrictions and
  secure counterparts.

## Scope limits that remain deliberate

- The standalone Java fixture uses the JDK `HttpServer` and `java.net.URI`;
  the new Spring Boot fixture is a separate real Spring MVC application, and
  the new ASP.NET Core fixture is a separate .NET 10 minimal API application.
  This environment currently has no `dotnet` or Maven executable, so those two
  framework apps cannot be compiled or runtime-verified locally. Their builds
  and runtime tests are wired into CI and Docker Compose, but remain pending
  successful external execution. Go, PHP, NGINX and Apache families are not
  part of this candidate.
- OAuth uses a fixed, non-exchangeable synthetic code marker. OIDC logout tests
  only `post_logout_redirect_uri` validation and does not authenticate or end a
  session. The SAML-style fixture tests RelayState redirection only; it does not
  implement XML signatures, assertion validation or request-state binding.
- The learner path is a curated 19-exercise introduction, not a complete
  one-page UI for all 105 cases. Progress is self-reported in browser storage,
  not verified by a grading engine. Levels above 6 are not implemented yet.
- The evaluator is scanner-independent by design, but it is not a scanner
  launcher or a fully automatic finding-to-case mapper. An external run must
  export findings with Academy case IDs and evidence references.
- Browser integration tests are present, but the current managed Chromium
  policy blocks local HTTP navigation. They are skipped locally and must pass
  in the configured GitHub Actions browser job before calling the browser
  release gate complete.

## Verification performed in this environment

- `python -m pytest -q`: **43 passed, 17 skipped** on Python 3.13.5. Eleven
  skips are browser integration tests blocked by managed Chromium's local URL
  policy; six framework integration checks are skipped because .NET 10 SDK
  and Maven are not installed in this environment.
- Node.js parser tests run on Node 22.16.0; Java integration tests compile and
  run with OpenJDK 21.0.12. ASP.NET Core and Spring Boot runtime checks are
  configured but cannot be run locally without their toolchains.
- The current wheel builds successfully with the already-installed build
  backend (`pip wheel --no-build-isolation --no-deps`) and installs into a
  separate target directory. The installed CLI exports all 105 cases with
  61 vulnerable and 44 safe records; the wheel contains all ASP.NET Core and
  Spring Boot source, project, Dockerfile and resource files. Isolated PEP 517
  build-dependency installation could not run because outbound package access
  is blocked, so the successful local build used the preinstalled setuptools.
- Compose and CI YAML parse successfully; Python source compiles; `git diff
  --check` is clean. Framework Docker health checks now use .NET's `HttpClient`
  and the JDK `HttpClient` to call each application's `/health` endpoint,
  rather than relying on Bash, `curl` or `wget`. A static import review found
  and corrected unused imports and an import-order issue that the configured
  Ruff checks would report. Ruff
  itself could not be installed because outbound package access is unavailable.
  The Python 3.11/3.12 CI matrix also builds a standard wheel after tests.
- `scripts/compose_smoke.sh` and a dedicated `compose-integration` CI job now
  build all five images, wait for all eight HTTP health endpoints and all five
  Docker health checks, verify loopback-only host publication, exercise
  vulnerable and secure Python/Node/Java/ASP.NET Core/Spring Boot routes, and
  test restart recovery. Actual Docker build/health/restart remains unverified
  here because Docker/Compose are not installed.
- Python 3.11/3.12 and unrestricted Chromium are also not available locally.
  The matching CI matrix and browser job are configured but have not yet run.

## Release gates still to close

1. Run the new `compose-integration` CI job (or `bash scripts/compose_smoke.sh`)
   on a Docker-enabled runner; fix any real image, health-check or restart errors.
2. Run CI's Python 3.11/3.12 matrix, Ruff lint and real Chromium browser job; fix
   any environment-specific failures.
3. Run the new ASP.NET Core and Spring Boot builds and live tests in CI and
   Compose; review the actual compiler/runtime results and correct any issues
   before marking those framework families complete.
4. Decide whether full OIDC session lifecycle and signed SAML message/state
   validation are in scope, or retain the explicitly labelled redirect-only
   fixtures.
5. Expand the guided learner path beyond Level 6 and add a real progress
   verification/grading mechanism only if it can remain separate from the
   scanner's ground-truth answer key.
6. Build a full test-profile adapter that converts external scanner output to
   stable Academy case IDs, preserves raw evidence and runs HTTP/browser profiles
   reproducibly. The current scorecard accepts already mapped findings.
7. After release gates pass, bump the package version, regenerate the wheel,
   tag the release and publish the source through the repository's actual remote.


## Release handoff additions — 2026-12-22

- Added `scripts/release_gate.sh`, a strict end-to-end local release runner. It checks Python, Node, JDK, Maven, .NET and Docker/Compose prerequisites; installs the development/browser extras; verifies Chromium; runs Ruff, both framework builds, non-browser and browser test suites; fails on unexpected test skips; builds the wheel; and runs the full Compose smoke test. It reports all missing required commands together.
- Added `docs/GITHUB_SETUP.md` with steps to create a separate private Academy repository, review and commit the candidate, add a distinct GitHub remote, and push the candidate branch to the new repository's initial `main` branch. The bundle-based `origin` remains untouched.
- CI now has bounded job timeouts, explicit Maven/.NET toolchain reporting, and per-Python-version wheel artifacts retained for 14 days.
- Current local revalidation: `python -m pytest -q` reports 43 passed and 17 skipped. The 11 browser skips are due to the managed Chromium local-URL block; four ASP.NET/Spring fixture tests and two service-discovery tests skip because .NET 10 and Maven are missing.
- The strict release runner was invoked and correctly reported all currently missing commands: `mvn`, `dotnet`, and `docker`. Ruff is also not installed in this environment; Playwright local navigation remains blocked by the managed browser policy. These are environment blockers, not passed release gates.
- Rebuilt wheel is installed in an isolated target directory. Its manifest export reports 105 unique cases: 61 vulnerable and 44 safe. The wheel contains the .NET, Spring, Java, Node, learner, and evaluator package sources.
- No GitHub repository was created, no source was pushed, and no release tag was created. The connected GitHub account did not expose an Academy repository or a repository-creation action. Do not push Academy content to Redirectible.
