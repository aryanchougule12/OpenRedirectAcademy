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

All Compose-published host ports bind to loopback. The PHP parser fixtures retain intentionally weak validation decisions but have a final lab-only sink rail, so they cannot issue arbitrary external redirects. OAuth uses non-exchangeable synthetic code markers. The OIDC exercise tests `post_logout_redirect_uri` validation with a non-JWT marker; it does not authenticate users or implement a full logout lifecycle. The SAML service uses a fixed synthetic HMAC-SHA256 teaching mechanism, not XML-DSig, asymmetric IdP signatures, assertion validation or production authentication. The SAML IdP now refuses to mint signed markers for destinations outside its local-path allowlist. These services are intentionally non-production training fixtures.

## Verification

The GitHub Actions workflow runs four jobs on every push to the integration branch:
- **Python 3.11 and 3.12** — Ruff, the complete non-browser unit/ground-truth suite, all runtime-backed fixtures, wheel builds, wheel-content verification and artifact uploads. CI installs Node, Java, .NET, Go, PHP, nginx and Apache. The test helper skips unavailable optional runtimes locally but fails the job if a required runtime is missing in CI.
- **Real-browser integration** — Chromium regressions (`pytest -m browser`), including the learner-platform browser test. Missing Chromium is a failure in CI, not a silent skip.
- **.NET 10 / Spring Boot** — ASP.NET Core and Spring Boot build checks.
- **Docker Compose integration** — health checks, loopback-only host bindings, vulnerable/safe smoke requests, the learner-page answer-key check derived from `redirect_academy.learning.CHALLENGES`, and restart recovery.

### Independent verification (Phase 2)

The audit's remediation commits were independently re-verified by a separate review
pass (eight read-only review agents + live reproduction by the integration reviewer),
not merely by observing green CI. Every confirmed high/medium finding was reproduced
and then shown fixed with a live run where applicable — including a **load-bearing
check** on the Apache `enc-safe` control (reverting the fix reproduces the 302 open
redirect and fails the test). Dispositions and evidence are in
`docs/SECURITY_AUDIT.md` ("Resolution dispositions") and `docs/SECURITY_RESOLUTION.md`.
Limitations carried forward honestly: SAML signing is a synthetic HMAC teaching aid
(M2, PARTIAL), and Docker Compose is validated **CI-only** here (no local daemon).
The catalogue review closed L4 as intentional semantic reuse: shared strict Go controls
and OAuth match-mode controls preserve their distinct routes, recipes and vulnerable
behaviors. See `docs/SECURITY_RESOLUTION.md`.

### Containerized deployment coverage

The Compose project now runs **10 containers**: the Academy application, Node.js, Java, ASP.NET Core, Spring Boot, nginx, Apache, Go, PHP and the SAML RelayState service. The OAuth2/OIDC service is mounted within the Academy identity-provider container at `/oauth2`, so it does not need a separate container. Host ports **8181–8193** are published only on `127.0.0.1`. The Compose smoke job verifies **13 HTTP health endpoints**, the new services' vulnerable and secure routes, loopback bindings and restart recovery.

The new nginx, Apache, Go and PHP fixtures are tested both against real runtimes in the Python CI jobs and as containers in Compose. The SAML fixture is likewise tested in the Python job and as its own container. A successful Compose job is the deployment-level validation; the Python job is the process-level runtime validation.

At commit `bccc447746354783a75966853512cc8395a7e0b2`, Actions run [#45](https://github.com/aryanchougule12/OpenRedirectAcademy/actions/runs/51524571477) passed all four jobs. Each Python version reported **143 passed, 14 deselected** and verified a fresh wheel installation plus the 161/92/69 manifest. Browser integration reported **14 passed, 143 deselected**. Compose reported all 13 endpoints healthy across all ten containers, with fixture and restart checks passing. Docker verification remains CI-only in this review environment.

CI checks the wheel for runtime assets across all nine sidecar families, then installs it in a fresh virtual environment outside the checkout and runs the installed CLI to verify the manifest. The package remains version `0.4.0`; no new release tag has been created.

## Remaining work

1. Complete independent behavioral verification across the full 161-case catalogue. CI passing means the implemented regressions pass; it does not by itself prove every expected vulnerable/safe classification is correct. Record reproducible evidence for each case and its secure counterpart, and keep any unsupported browser/runtime cases out of the applicable denominator.
2. Expand protocol realism only where explicitly scoped: a real OIDC session/logout lifecycle and production-grade SAML XML-DSig, asymmetric signing/certificate validation, assertion validation and request-state binding remain out of scope.
3. Broaden the scanner-import adapter's supported third-party export formats as needed. The adapter maps imported findings to Academy case IDs and feeds the evaluator; it is not a scanner launcher.
4. Container base images remain pinned to `tag@sha256:` digests. CI OS packages (`apt-get install nginx apache2`) and the `shivammathur/setup-php` toolchain install remain sourced from upstream repositories; the `go 1.27` floor is intentionally sourced from `go-version-file`. The prior workflow's SHA-pinned Node 20 actions were upgraded in the current hardening change to verified Node 24 action revisions; a fresh CI run is required to validate those upgrades.
5. After the independent validation and release gates are complete, decide on a package version bump and release tag (currently `0.4.0`).

## Independence rule

The Academy is the external target corpus. Do not tune expected labels around one scanner and do not report an Academy-only score as real-world accuracy. Preserve separate results for a scanner's own tests, the Academy, other labs and independent manual validation.

