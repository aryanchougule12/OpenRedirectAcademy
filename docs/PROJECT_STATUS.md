# Open Redirect Academy — current project status

**Repository:** [aryanchougule12/OpenRedirectAcademy](https://github.com/aryanchougule12/OpenRedirectAcademy)  
**Package version:** `0.4.0` (release tag/version bump not yet performed)  
**Working scope:** Academy only. Redirectible is a separate scanner and is not imported, modified or tuned by this project.

## Implemented

- Eight loopback services: four Python/FastAPI services plus Node.js 22, Java 21, ASP.NET Core on .NET 10, and Spring Boot 4.2.1.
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

The expanded 113-case revision passed GitHub Actions run [#12](https://github.com/aryanchougule12/OpenRedirectAcademy/actions/runs/51317255785) on commit `25239f780955073d223201545f308275ee78249b`. All four jobs completed successfully:
- Python 3.11 and 3.12: Ruff, unit/ground-truth tests, wheel builds and artifact uploads passed.
- Real Chromium browser integration passed (11 browser regressions).
- .NET 10 ASP.NET Core and Spring Boot build checks passed.
- Docker Compose integration passed, including eight HTTP health endpoints, loopback-only host bindings, method-specific vulnerable/safe smoke requests, and restart recovery.

The method-family implementation and its matching secure controls are CI-verified on that commit. The package remains version `0.4.0`; no new release tag has been created.

## Remaining work

1. Run the full CI matrix and Compose/browser integration against the 113-case revision and fix any regressions.
2. Expand protocol realism only where explicitly scoped: a real OIDC session/logout lifecycle and signed SAML/state-binding fixtures are not implemented today.
3. Add additional runtime families (for example Go, PHP or reverse proxies) only with runtime-backed demonstrations and paired secure controls.
4. Improve the learner path beyond the current curated 20 exercises without exposing evaluator answer keys.
5. Build a reproducible adapter from scanner exports to Academy case IDs and evidence records. The current evaluator intentionally consumes already-mapped findings; it is not a scanner launcher.
6. After expanded scope and release gates are reviewed, decide on a package version bump and release tag.

## Independence rule

The Academy is the external target corpus. Do not tune expected labels around one scanner and do not report an Academy-only score as real-world accuracy. Preserve separate results for a scanner's own tests, the Academy, other labs and independent manual validation.
