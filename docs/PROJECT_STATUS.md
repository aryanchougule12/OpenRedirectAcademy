# Open Redirect Academy — current project status

**Repository:** [aryanchougule12/OpenRedirectAcademy](https://github.com/aryanchougule12/OpenRedirectAcademy)  
**Package version:** `0.4.0` (release tag/version bump not yet performed)  
**Working scope:** Academy only. Redirectible is a separate scanner and is not imported, modified or tuned by this project.

## Implemented

- Loopback services: four core Python/FastAPI services (portal, identity provider, attacker sink, internal app) plus runtime sidecars for Node.js 22, Java 21, ASP.NET Core on .NET 10, Spring Boot 4.2.1, Go 1.27 and PHP 8.3; real nginx 1.24 and Apache httpd 2.4 reverse proxies; a standalone OAuth2/OIDC authorization server mounted under `/oauth2` on the identity provider; and a SAML RelayState service.
- Redirect-following fetch preview with strict configured-loopback allowlisting, authority checks and per-hop revalidation.
- HTTP Location status codes, Refresh/meta refresh, JavaScript navigation, window.open, DOM sources, login/logout return targets, OAuth/OIDC redirect-parameter fixtures, SAML-style RelayState, redirect chains, weak URL validators, parameter pollution and header/cookie/body/path input surfaces.
- Method-specific HEAD, PUT, PATCH and DELETE redirect routes, paired with secure counterparts. Tests capture the first response without following it so original method/status semantics are observable.
- Runtime-backed URL parser/framework exercises for Python, Node.js, Java, ASP.NET Core, Spring Boot, Go and PHP, plus real nginx and Apache reverse-proxy redirect/normalization behaviour.
- A **161-case** ground-truth catalogue: **92 vulnerable** and **69 safe** cases. Every vulnerable case maps to a safe control. Exported metadata includes family, runtime, browser requirement, evidence type, request recipe and secure-control ID. The latest expansion adds runtime-backed nginx, Apache, Go and PHP cases, a standalone realistic OAuth2/OIDC server (mounted under `/oauth2`) and a SAML RelayState service.
- An offline evaluator producing JSON/Markdown scorecards with confirmed vs candidate findings, root-cause family/runtime/difficulty/surface grouping, and correct exclusion of browser-only cases in HTTP-only profiles.
- A **35-exercise** learner path across Levels 0–6 with progressive hints, request recipes, evidence checklists, filters, mitigation retests, optional browser-local self-grading and self-reported progress. The public learning page is separate from private ground-truth labels and does not expose them.

## Safety and protocol scope

All service examples and redirect outcomes are constrained to local Academy services. Compose host ports bind to loopback. OAuth uses a non-exchangeable synthetic code marker. The OIDC exercise tests only `post_logout_redirect_uri` validation using a non-JWT marker; it does not authenticate users or implement a full logout lifecycle. The SAML-style exercise covers RelayState redirect handling only; it does not implement XML signatures, assertion validation or request-state binding.

## Verification

The GitHub Actions workflow runs four jobs on every push to the integration branch:
- **Python 3.11 and 3.12** — Ruff, the full unit/ground-truth suite (`pytest -m "not browser"`), wheel builds and artifact uploads. This job installs the Node, Java, .NET, Go and PHP toolchains and the nginx/Apache packages, so the expansion runtimes' tests execute here rather than skip.
- **Real-browser integration** — Chromium regressions (`pytest -m browser`), including the new learner-platform browser test.
- **.NET 10 / Spring Boot** — ASP.NET Core and Spring Boot build checks.
- **Docker Compose integration** — `scripts/compose_smoke.sh`: HTTP health endpoints, loopback-only host bindings, method-specific vulnerable/safe smoke requests, the leak-proof learner-page check (now derived from `redirect_academy.learning.CHALLENGES`), and restart recovery.

### CI vs. Docker Compose coverage (important)

The new runtime fixtures — **nginx, Apache, Go, PHP, the OAuth2/OIDC server and the SAML RelayState service** — are exercised by the **Python test job in CI**, which installs the required toolchains and runs their `pytest` suites against real runtimes. They are therefore under continuous verification.

The **Docker Compose integration job still brings up only the original five-container stack** (the academy container plus the Node, Java, ASP.NET Core and Spring Boot sidecars). It has **not** yet been extended to run the five new services as containers: the Docker Compose wiring for them is proposed per-service in each service's `INTEGRATION.md` and remains **unverified**, pending a Docker-capable environment (the SAML service additionally needs its Dockerfile authored). The OAuth2/OIDC server is served in-process by the academy container via the `/oauth2` mount, so it is reachable in the existing Compose stack without a separate container.

The package remains version `0.4.0`; no new release tag has been created.

## Remaining work

1. Extend the Docker Compose integration to the five new services (nginx, Apache, Go, PHP, SAML). This requires authoring the SAML service Dockerfile and building/verifying all five containers in a Docker-capable environment, then adding them to `compose.yaml` and `scripts/compose_smoke.sh`. Their per-service Compose proposals live in each service's `INTEGRATION.md`. The runtimes themselves are already CI-verified by the Python test job (see Verification).
2. Expand protocol realism only where explicitly scoped: a real OIDC session/logout lifecycle and signed SAML signatures / request-state binding are not implemented today (the SAML service documents its HMAC stand-in for XML-DSig).
3. Broaden the scanner-import adapter's supported export formats as needed. The adapter maps third-party scanner findings to Academy case IDs and feeds the evaluator; it is not a scanner launcher.
4. After expanded scope and release gates are reviewed, decide on a package version bump and release tag (currently `0.4.0`).

## Independence rule

The Academy is the external target corpus. Do not tune expected labels around one scanner and do not report an Academy-only score as real-world accuracy. Preserve separate results for a scanner's own tests, the Academy, other labs and independent manual validation.
