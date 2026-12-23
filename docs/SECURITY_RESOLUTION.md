# OpenRedirectAcademy — security audit resolution

**Audit baseline:** `docs/SECURITY_AUDIT.md`  
**Resolution branch:** `claude/youthful-euler-la8tic`  
**Validated code commit:** `07e513350332f751ac3371d3c63a11153fa22683`  
**CI:** [Run #33 — all four jobs successful](https://github.com/aryanchougule12/OpenRedirectAcademy/actions/runs/51397001757)

This document records the resolution work performed after the eight-agent read-only audit. It does not replace the original audit report, which remains the historical record of findings and reproduction evidence.

## Resolved findings

| Audit item | Resolution | Verification |
|---|---|---|
| H1 — Apache `enc-safe` bypass | Route now proxies to the validated `/redirect/path-safe` handler; the longer `/enc-safe` ProxyPass is ordered before `/enc`. Apache origin interpolation is regex-escaped. | Regression covers encoded and literal absolute URLs; Apache runtime suite and Compose smoke pass. |
| H2 — Unmapped confirmed findings inflate precision | Evaluator now exposes mapped-only precision and counts unmapped confirmed findings in the conservative headline precision denominator. | Regression: one TP plus ten unmapped confirmed alerts yields mapped precision 1.0 and conservative precision 0.0909. Golden scorecard updated to distinguish the two metrics. |
| H3 — PHP routes can redirect to arbitrary hosts | The six intentionally weak PHP examples retain their vulnerable validation logic but now pass their destination through a lab-only exact scheme/host/effective-port/path sink rail. Arbitrary external destinations are rejected. | Tests cover weak-validator bypass inputs to all six routes; PHP runtime suite and Compose smoke pass. |
| M1 — OAuth2/OIDC request recipes are non-functional | New `/oauth2/*` recipes include the required client ID, nonce, S256 PKCE challenge, preserved match mode, correct logout hint and token-marker exchange details. Legacy IdP recipes remain separate. | A ground-truth test executes the six new recipes through the mounted identity-provider application. |
| M3 — Wrong SAML input parameter | `saml-unsolicited` now declares `RelayState`. | Manifest assertion and SAML tests pass. |
| M4 — NGINX safe test did not test header stripping | Vulnerable and safe routes now use the same header-dependent backend; the safe proxy strips the client forwarding header. | NGINX runtime test expects the backend to reject the missing forwarded authority; test passes in CI. |
| M5 — Browser-only normalization evidence | `go-backslash-relative` and `weak-relative-slash` are now marked browser-required, with browser-navigation evidence. | Ground-truth metadata test and browser CI job pass. |
| M6 — DOM postMessage recipe route mismatch | Recipe URL now identifies `/client/postmessage-frame`; browser setup documents the parent page that sends the message. | Manifest assertion and browser suite pass. |
| M7 — Incomplete wheel contents | Added Go/PHP package initializers, package-data rules and `MANIFEST.in`; CI verifies relevant runtime assets in the built wheel archive without importing application modules. | Both Python-version jobs build the wheel and pass the archive-content check. |
| M8 — New services not in Compose | Added nginx, Apache, Go, PHP and SAML containers with loopback-only host ports, health checks and vulnerable/safe smoke coverage. Auth/OIDC remains mounted inside the Academy container. | Compose job passes for ten containers and thirteen health endpoints. |
| M9 — SAML route collision | New SAML RelayState vulnerable endpoint uses `/saml/acs-relaystate-open`, distinct from the original portal route. | Adapter regression verifies the SAML service route maps to the correct case. |
| M10 — Sink-bound fixture metadata | Manifest recipes expose a `sink_bound` flag for cases whose runtime safety rails require the controlled local sink. | Evaluator includes the flag in per-case output; ground-truth and adapter tests pass. |
| L1 — XML entity-expansion robustness | SAML parser rejects oversized decoded messages and DTD/entity declarations before ElementTree parsing. | Parser regression rejects a DTD/internal-entity sample. |
| L2 — Non-ASCII signature input | SAML HMAC verification validates the expected fixed-length hexadecimal signature representation before constant-time comparison. | Regression confirms malformed non-ASCII signature input fails closed. |
| L3 — Runtime tests can silently skip in CI | Shared test helper preserves local optional skips but fails CI when a required runtime or browser is missing. | CI provisions required toolchains and all four jobs pass. |
| L5 — Apache origin interpolation | Origin used in the rewrite condition is regex-escaped. | Apache configuration/runtime tests pass. |
| L6 — Over-broad browser metadata | Browser-required metadata no longer marks every Node case or every meta/refresh-labelled case by broad category; it identifies the specific cases whose proof depends on browser parsing/navigation. | Ground-truth metadata regression and browser job pass. |

## Partially resolved / explicit limitations

### SAML cryptography

The signing-oracle issue is closed: the synthetic IdP refuses destinations outside its allowlist, and the secure ACS independently validates the Destination. The documentation now describes HMAC-SHA256 as a **synthetic integrity teaching aid**, not XML-DSig or an authentication mechanism.

This does **not** implement production SAML cryptography. The fixture still uses a fixed lab-only shared HMAC key and does not implement XML canonicalization, asymmetric IdP signing/certificate validation, assertion conditions, audience restrictions or encryption. The SAML service must not be represented as a production SAML implementation.

### Remaining accuracy work

The audit's structural manifest checks remain useful, but the catalogue still requires broader independent behavioral verification. The 161-case count and green CI do not establish that all 161 vulnerable/safe classifications have been independently validated against actual runtime/browser behavior. The next benchmark-readiness step is a case-by-case evidence matrix recording the vulnerable response/behavior, secure counterpart behavior, runtime/browser requirement and reproducible evidence.

The audit also identified near-overlapping safe controls (including Go and OAuth examples) and interchange fields that are not currently preserved by every adapter path. Those are not silently marked resolved here; review them as part of the independent case-by-case validation and adapter-format expansion.

## Validation record

GitHub Actions run #33 on commit `07e513350332f751ac3371d3c63a11153fa22683` completed successfully:

- `test (3.11)` — success
- `test (3.12)` — success
- `browser-integration` — success
- `compose-integration` — success

The Compose smoke test confirms the ten-container stack, thirteen health endpoints, loopback-only host bindings, vulnerable/secure route probes and restart recovery. The Python jobs run the direct runtime suites, lint, build and inspect the distribution wheel. The browser job executes the Chromium regressions.

**Scope boundary:** all work is confined to the OpenRedirectAcademy integration branch. `main` and the separate Redirectible scanner were not modified; no pull request was created.
