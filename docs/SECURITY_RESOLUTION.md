# OpenRedirectAcademy — security audit resolution

**Audit baseline:** `docs/SECURITY_AUDIT.md`  
**Resolution branch:** `claude/youthful-euler-la8tic`  
**Historical validation record:** commit `07e513350332f751ac3371d3c63a11153fa22683`, CI run #33. Current verification is recorded below.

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
| L7 — Floating supply-chain versions | All 8 GitHub Actions pinned to full commit SHAs (with `# vN` comments); all 14 container base-image `FROM`s pinned to multi-arch `tag@sha256:` digests; the stray `python:3.13-slim` apache/saml images aligned to the CI-tested `python:3.12-slim`. `go 1.27` floor left as-is (single source: `go-version-file`). | Action SHAs resolved via `git ls-remote`; image digests resolved via the registry API; the CI Compose build validates the digests. |

## Independent verification (Phase 2 review)

After the remediation commits above, an independent verification pass was run
**on top of `5e54679`** (the resolution tip), separate from the engineer who wrote
the fixes. Method: eight read-only review agents (one per area) statically audited
whether each fix genuinely closes its finding and whether the regression test
exercises the real control; the integration reviewer then **independently
reproduced the behavioral findings with live runs** (not merely "CI is green").

Key live evidence (reproduction scripts retained under the review scratchpad):

- **H1 (load-bearing):** against a running `apache2` on 127.0.0.1:8190, reverting
  `/enc-safe` to the vulnerable `/redirect/path` backend made the literal
  `GET /enc-safe/http://localhost:8183/collect` return **302** to the sink and the
  regression test fail (`assert 302 == 400`); restoring the fix returned **400**.
  The control is real and the test is load-bearing.
- **M1:** driving all six `/oauth2/*` recipes (as the manifest emits them) through
  the mounted IdP — 4 vulnerable → 302 to the attacker host; 2 safe → 400 with
  `invalid_redirect_uri` / `invalid_post_logout_redirect_uri` (the exact-URI
  control, not an incidental error).
- **H2:** 1 true positive + 10 unmapped-confirmed findings → headline
  `confirmed_precision` **0.0909** (1/11) with `mapped_confirmed_precision` 1.0;
  the previously-perfect noisy scanner is now penalized.
- **H3:** live php 8.3 service — external destinations rejected (400) on every
  vulnerable route, while the intentionally-weak validators remain demonstrable
  (302 to the off-origin sink `localhost:8183` via host-only allowlist / user-info
  bypass); the safe control rejects the same input.
- **M2 / L1 / L2 (SAML):** off-allowlist destinations refused before signing;
  DOCTYPE/ENTITY and oversized decoded input rejected before `ElementTree`;
  non-ASCII signature → 403 (fails closed, no 500).
- **M4:** live nginx safe route strips the client forwarding header → backend 400.
- **M7:** clean-venv install of the freshly built wheel; the nginx launcher reads
  its template from `site-packages` and renders the config without error.
- **L3:** with `ACADEMY_REQUIRE_RUNTIMES=1`, a missing runtime converts a skip into
  `pytest.fail` — CI can no longer pass by silently skipping.
- **M3 / M5 / M6 / M9 / M10:** confirmed via manifest assertions and the non-browser
  ground-truth suite.

Full disposition table: see `docs/SECURITY_AUDIT.md` → "Resolution dispositions".

### Reviewer-confirmed limitations

- **M2** remains **PARTIAL** by design: the synthetic HMAC still uses a hardcoded
  lab secret and is not XML-DSig; the oracle is closed and the wording is honest.
- **M8** is **verified CI-only**: the review environment has no Docker daemon, so
  the ten-container stack could not be run here. Loopback-only host bindings were
  confirmed statically for all 13 published ports; the container runtime, health
  checks and restart recovery are validated by the CI Compose job. Minor: the
  `nginx-proxy`, `aspnet-parser` and `spring-parser` services lack a Compose-level
  `healthcheck` (the smoke script still polls every `/health` endpoint). Apache's
  `apache-proxy` service also has no Compose-level healthcheck; this distinction is
  reflected by the smoke script's endpoint polling.
- **L4** is **CLOSED — intentional semantic reuse**. `safe-go-parse-authority` and
  `safe-go-relative` share a strict relative-path handler while exercising distinct
  vulnerable parser behaviors and retaining separate routes, recipes, IDs and tests.
  The OAuth examples also retain distinct legacy `/authorize` and mounted
  `/oauth2/authorize?match=...` implementations; the latter's prefix, substring and
  wildcard modes are separate cases with one exact-match control. These overlaps do
  not invalidate the labels or mappings, so all 161 cases remain in the catalogue.

## Partially resolved / explicit limitations

### SAML cryptography

The signing-oracle issue is closed: the synthetic IdP refuses destinations outside its allowlist, and the secure ACS independently validates the Destination. The documentation now describes HMAC-SHA256 as a **synthetic integrity teaching aid**, not XML-DSig or an authentication mechanism.

This does **not** implement production SAML cryptography. The fixture still uses a fixed lab-only shared HMAC key and does not implement XML canonicalization, asymmetric IdP signing/certificate validation, assertion conditions, audience restrictions or encryption. The SAML service must not be represented as a production SAML implementation.

### Remaining accuracy work

The case-by-case evidence matrix now records all 161 declared classifications, control mappings, runtime/browser needs and evidence references. It does not claim 161 newly captured raw responses: evidence includes live sweeps, crafted-payload tests, runtime tests, browser navigation, and CI-only runtime evidence. Further direct capture of cases currently supported by committed tests remains useful benchmark work, but the evidence tiers are stated separately and are not added as if they were raw captures.

The audit also identified near-overlapping safe controls (including Go and OAuth examples). Independent catalogue review confirmed these are deliberate semantic reuse and distinct match modes, as recorded under L4 above. Interchange fields that are not currently preserved by every adapter path remain separate adapter-format work.

## Validation record

GitHub Actions run #33 on commit `07e513350332f751ac3371d3c63a11153fa22683` completed successfully:

- `test (3.11)` — success
- `test (3.12)` — success
- `browser-integration` — success
- `compose-integration` — success

The Compose smoke test confirms the ten-container stack, thirteen health endpoints, loopback-only host bindings, vulnerable/secure route probes and restart recovery. The Python jobs run the direct runtime suites, lint, build and inspect the distribution wheel. The browser job executes the Chromium regressions.

### Phase-2 review additions

The independent verification pass added two further commits on top of `5e54679`:
the **L7 supply-chain pinning** (Actions → commit SHAs, base images → digests,
`python` alignment) and these verification docs. Local re-verification at review
time: non-browser suite **140 passed, 3 skipped** (.NET 10 absent), ruff clean;
browser regressions pass against a real Chromium (the one combined DOM-sources
test shows a local-only `/favicon.ico` sink-event artifact and is green in CI).
GitHub Actions **run #35** (`51408515565`) on commit `cc82d0c` completed with all
four jobs successful — `test (3.11)`, `test (3.12)`, `browser-integration` and
`compose-integration`. The `compose-integration` job building successfully confirms
the L7 image-digest pins resolve and build (first real exercise of those digests).

### Current branch-tip check

Implementation commit `ebab15cd95dffc33fc3db12ec7554ad4c0f5e9a1` was verified by GitHub
Actions [run #43](https://github.com/aryanchougule12/OpenRedirectAcademy/actions/runs/51523028552).
Commit `ebc77fcfac6a6ed5ea3a22c3c4df525d725ced79` was verified by
[run #44](https://github.com/aryanchougule12/OpenRedirectAcademy/actions/runs/51523815716).
The current branch tip `bccc447746354783a75966853512cc8395a7e0b2` was verified by
[run #45](https://github.com/aryanchougule12/OpenRedirectAcademy/actions/runs/51524571477).
The workflow hardening commit `ad10c7fe48d64138ab48a7a7de2fd8fdd2f0ede5` was verified by
[run #46](https://github.com/aryanchougule12/OpenRedirectAcademy/actions/runs/51535187260).
All four jobs in each run completed successfully: `test (3.11)`,
`test (3.12)`, `browser-integration` and `compose-integration`. This establishes CI
verification for the branch tip; Docker remains CI-only in this review environment.
The wheel was also installed locally in a separate virtual environment.

Run #46 logs show **143 passed, 14 deselected** in each Python matrix job;
**14 passed, 143 deselected** in the browser job; and a successful Compose smoke
run reporting all 13 health endpoints healthy across all 10 containers, vulnerable
and safe fixture probes, and restart recovery. Both Python jobs also verified all
listed runtime files in the wheel, installed the wheel in a fresh virtual environment,
and ran its installed CLI to confirm the 161/92/69 manifest.

Run #42 exposed a flaky browser assertion where a later `/favicon.ico` sink event
could follow the expected `/` navigation. The test now checks the controlled sink's
navigation and accepts later favicon traffic; the independent testing reviewer
confirmed that the assertion still proves the redirect. Run #43 passed the browser
suite with 14 tests.

An independent static review confirmed the current H1/H3/SAML mitigations and the
documented protocol limits. M2 remains partially resolved because the synthetic SAML
signature is HMAC rather than XML-DSig. M8 remains CI-verified only: local Docker was
unavailable. CI's Compose smoke script polls all 13 HTTP endpoints; Compose-level
healthchecks are not configured on every individual service.

**Scope boundary:** all work is confined to the OpenRedirectAcademy integration branch. `main` and the separate Redirectible scanner were not modified; no pull request was created.

