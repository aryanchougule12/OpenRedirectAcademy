# OpenRedirectAcademy — Independent Security & Correctness Audit

**Branch:** `claude/youthful-euler-la8tic` @ `31cb8e6`
**CI:** run #17 (`51337602051`) — all four jobs green.
**Method:** eight independent, read-only auditors (one per area), each producing evidence, reproduction steps and severities. The integrator (this session) then independently reproduced every material finding. Per-auditor reports: `/tmp/.../scratchpad/audits/A1..A8-*.md`.

> This is the audit phase. **No code was changed.** Reproducing a lab's *intentional* open redirect is not a finding; findings are mislabeled/broken controls, misclassifications, non-executable ground-truth recipes, duplicates, leakage, protocol/crypto errors, and real defects in the harness itself.

## Headline

- **Classification integrity is fundamentally sound.** 161 cases / 92 vulnerable / 69 safe; all 92 vulnerable cases have a same-origin secure-control pair; 0 malformed/cross-origin pairs; no full-signature duplicates; no answer-key leakage to the public learner page.
- **One confirmed control failure:** the Apache `enc-safe` case is labeled *safe* but is a live open redirect (H1).
- **A systemic ground-truth weakness:** several machine-readable `request_recipe`s do not actually drive their case (OAuth2 ×6, two SAML, dom-postmessage) — so "161 cases" ≠ "161 recipe-reproducible cases." CI stays green because recipes are published metadata, not executed by the evaluator.
- **One evaluator metric flaw:** a noisy scanner can inflate precision via unmapped-but-confirmed findings (H2).

Verdict: a larger catalogue that is *mostly* trustworthy, but **not yet** a ground-truth-validated benchmark. The items below should be resolved before using it as a scanner baseline.

---

## HIGH

### H1 — Apache `enc-safe` "safe" control is bypassable (open redirect) — CONFIRMED LIVE
*A1-F1. Criterion 2 failure (control does not prevent the behaviour).*
The guard rejects only encoded separators `(%2f|%5c|%3a)` and proxies `/enc-safe` to the **same** reflecting backend as the vulnerable `/enc` route; `MergeSlashes off` preserves literal `//`.
Files: `apache_service/conf.py:128-131` (guard), `:161,:163` (both ProxyPass → `/redirect/path`); test only probes the encoded form (`tests/test_apache_service.py:280-282`).
**Reproduced live** (I started the Apache fixture on 8190):
- `GET /enc-safe/http:%2f%2flocalhost:8183%2fcollect` → **400** (guard fires)
- `GET /enc-safe/http://localhost:8183/collect` → **302 Location: http://localhost:8183/collect** (bypass)
Fix: route `enc-safe` to the validated `/redirect/path-safe` backend and/or broaden the guard to literal `//`,`\`,`:`. Add a test for the literal form.

### H2 — Adapter precision inflation via unmapped-but-confirmed findings — CONFIRMED
*A5-01.* `confirmed_precision = TP/(TP+FP)` counts only confirmed hits on *known safe* cases; a confirmed finding that fails to map is shunted to `unmapped_findings` and excluded from every metric.
Files: `scanner_adapter/adapter.py:74-80,110-123`; `evaluator.py:136-138`.
**Reproduced:** 1 real TP + 10 confirmed garbage findings → TP 1, **FP 0, precision 1.0**, 10 unmapped. A noisy scanner looks perfectly precise.
Fix: surface unmapped-confirmed as precision-affecting (or report an explicit "unmapped confirmed" count alongside precision).

### H3 — PHP vulnerable routes are unconstrained external open redirectors, contradicting their own doc — CONFIRMED
*A2-1. Containment/safety + documentation (classification stays "vulnerable").*
`router.php:10-11` states vuln routes are "deliberately constrained to the controlled local Academy sink; … not general external redirectors." False: 5/6 vuln routes emit `header('Location: '+input)` with no host check (Go enforces `pointsAtSink`, `go_service/main.go:113-168`). The PHP Dockerfile binds `0.0.0.0:8192`, so if ever network-exposed it is a genuinely abusable open redirector, and Go/PHP parity is broken.
Fix: add a sink rail mirroring Go, or correct the docstring. (Default compose binds loopback, which bounds real-world impact.)

---

## MEDIUM

### M1 — The six `/oauth2/*` recipes are non-functional → vulnerable cases unreachable — CONFIRMED
*A3-F1/F2 = A5-02/03 = A6-F01.* `manifest._request_recipe` (lines 361-377) emits legacy IdP params for the standalone server: `client_id=academy-client` (server requires `academy-oauth-client`, `oauth_service/app.py:47`), omits mandatory `nonce`+S256 `code_challenge` (`app.py:177-180`), drops the `match=substring|wildcard` selector (URL split on `?`), and uses the wrong logout hint.
**Reproduced:** driving all six published recipes through the live `/oauth2` mount → **400** for every one. The 4 vulnerable cases become false negatives; the 2 safe cases reject for the wrong reason (not the exact-URI control). Classification is still correct (the pytest suite uses correct params); the *recipe* is the defect.
Fix: make `_request_recipe` origin/endpoint-aware for `/oauth2/*` (correct `client_id`, `nonce`, S256 challenge, OIDC hint, preserve `match`), and add a test that drives each recipe through the mount.

### M2 — SAML signed-message control's advertised mechanism is illusory — CONFIRMED
*A4-F1.* `safe-saml-sig-verify` is documented safe because it "verifies an HMAC-SHA256 signature." In the deployed service the signature confers no authenticity: `/saml/idp/sso` is an **open signing oracle** (signs an attacker-chosen `destination` from query params, `app.py:75-96`) and `signing.py:26` ships a **hardcoded shared secret**. Safety actually rests solely on the Destination allowlist. Outcome ("safe") is correct; the taught mechanism is misleading.
**Reproduced:** `verify(build_saml_response(destination='http://evil…'), 'x', sign(...)) == True`.
Fix: have the IdP sign only allowlisted destinations, and reword the case/docstring to credit the allowlist (signature = integrity only).

### M3 — `saml-unsolicited` declares the wrong input surface — CONFIRMED
*A4-F2 = A6-F02.* `manifest.py:213` sets `parameter="SAMLResponse"`, but the redirect sink is **RelayState** (`app.py:158-167`); `SAMLResponse` is only a parse gate. A scanner fuzzing the declared parameter never sees the redirect.
Fix: `parameter="RelayState"` (keep SAMLResponse as a documented precondition).

### M4 — nginx `forwarded-host-safe` test does not exercise the control it advertises
*A1-F2 (static, High confidence).* The safe route proxies to a *different* backend (`/redirect/header-safe`, `portal.py:1012-1014`) that ignores all headers and always returns `/dashboard`, so the test passes even if the nginx `X-Forwarded-Host` stripping were deleted. Safety comes from the backend, not the advertised proxy control.
Fix: point `forwarded-host-safe` at `/redirect/header` so the header stripping is what neutralizes it.

### M5 — `go-backslash-relative` / `weak-relative-slash` evidence model is HTTP-only but the effect is browser-only — CONFIRMED (semantics)
*A2-2 = A6-F06.* Backslash `\`→`/` folding is WHATWG-browser behaviour, not RFC-3986. `urljoin` keeps `/\localhost…` same-origin; only a browser makes it off-origin. Yet the case is `browser_required=False`, `expected_evidence=http-location`. An HTTP-only scanner scores it a false negative.
Fix: mark `browser_required=True` / `expected_evidence=browser-navigation` for these.

### M6 — `dom-postmessage` recipe points at the wrong route — CONFIRMED
*A5-03.* Case route is `/client/postmessage-frame` but `request_recipe.url` is `/client/postmessage-parent?url=…`. An agent probing per recipe produces an unmappable finding.
Fix: align the recipe URL to the case route.

### M7 — Distributable wheel is silently incomplete — CONFIRMED
*A8-F2.* `pyproject.toml` `package-data` omits `nginx.conf.template`/`entrypoint.sh`, the Go/PHP sources and new Dockerfiles; `go_service`/`php_service` have no `__init__.py`; no `MANIFEST.in`. The nginx launcher reads the template at runtime (`launcher.py:39`) → `FileNotFoundError` in a wheel install. CI is green only because it uses an editable install; the uploaded wheel is never installed.
Fix: complete `package-data`/add `MANIFEST.in`; add a wheel-install smoke step.

### M8 — CI↔Compose gap: the five new services are not containerized — KNOWN/DOCUMENTED
*A8-F1 (+A2/A6 notes).* `compose.yaml` runs only the original 5 containers; `compose_smoke.sh` is hard-coded to them. go/php/nginx/apache have Dockerfiles (self-marked UNVERIFIED); saml and oauth have none (oauth is served in-process via the `/oauth2` mount). Process-level CI fixtures ≠ containerized deployment.
Fix (resolution phase): author the SAML Dockerfile, wire all five into compose + smoke, verify in a Docker-capable environment.

### M9 — `/saml/acs` route collision across two origins → mapping ambiguity — CONFIRMED
*A5-04 = A4-I2 = A6-F05.* `saml-relay` (portal:8181) and `saml-relaystate-open` (saml:8193) share `(method,path,parameter)=(GET,/saml/acs,RelayState)`; only `origin` (port) disambiguates. A finding reported via a non-loopback authority (Docker service name, hostname, `0.0.0.0`, unknown port) can't resolve origin → silently unmapped. (Verified: exactly one such collision in all 161.)
Fix: join on `(origin,path)` and/or give the two a distinct path.

### (cross-cutting) M10 — Sink-bound vulnerable cases need harness awareness
*A6-F08 = A2-6.* Go×5, Java×2, ASP.NET×2, Spring×2 (and SAML message cases) only emit the redirect when `{destination}` is the exact lab sink (`localhost:8183`); other hosts hit a safety rail → 400. Classification is correct, but a scanner-eval harness that doesn't inject the lab sink records spurious false negatives.
Fix: add a `sink_bound` flag to the manifest and honor it in the eval harness.

---

## LOW / INFO

- **L1 (A4-F3, confirmed):** `parse_saml_response` uses `ElementTree.fromstring`, which expands *internal* entities → billion-laughs DoS on `/saml/acs-unverified` and `/saml/acs-unsolicited`. (External-entity/XXE file read is correctly off.) Fix: `defusedxml` / forbid DOCTYPE.
- **L2 (A4-F4, confirmed):** non-ASCII `Signature` → `hmac.compare_digest` `TypeError` → 500 (fail-closed, no bypass). Fix: validate hex before compare.
- **L3 (A8-F3):** new-runtime fixtures `pytest.skip()` when a toolchain is missing; CI provisions them but nothing asserts they ran — a provisioning regression would pass as green skips. Fix: skip→fail in CI.
- **L4 (A2-3 / A6-F04):** near-duplicate safe controls — `safe-go-parse-authority` and `safe-go-relative` dispatch to the same handler (`main.go:359,364`); `oauth-redirect-uri` vs `oauth-redirect-uri-prefix` overlap (same origin). Correctly "safe"/"vulnerable", but overlap should be documented.
- **L5 (A1-F3):** Apache origin interpolated unescaped into a `RewriteCond` regex (`conf.py:124`); safe for the shipped `localhost` origin, weakens the allowlist for a dotted deployment host. Fix: regex-escape.
- **L6 (A2-7 / A6-F07):** safe node WHATWG controls are tagged `browser-navigation` via an `origin=="node"` heuristic though their safety is an HTTP 400 (no browser). Over-tags browser dependence.
- **L7 (A8-F4/F5/F6):** `go 1.27` floor is very new; third-party `shivammathur/setup-php@v2` and all actions on floating tags (not SHA-pinned); nginx/apache installed as whatever Ubuntu ships (not pinned 1.24/2.4); base images on floating tags; root Dockerfile `python:3.12-slim` vs apache `python:3.13-slim`.
- **Info (A5-05/06/07):** `srv-refresh`/`srv-meta` flagged browser_required though HTTP-detectable (under-credits recall; already baked into the golden denominator); interchange drops `parameter`/`injection_point`/`kind` (no scoring impact).

---

## Independently attested CORRECT (positive results)

- **Golden scorecard metrics are correct** (recomputed independently twice): TP 5, FP 1, FN 74, vulnerable_applicable 79, safe_applicable 67, precision 0.8333, recall 0.0633.
- **Manifest structure:** 161/92/69, 92 control pairs all vuln→safe same-origin, 0 malformed, 0 cross-origin, every vulnerable case paired, no full-signature duplicates, every route resolves to a real handler across 11 origins.
- **OAuth2/OIDC app logic:** S256 matches RFC 7636 test vector; `plain` downgrade rejected; PKCE verifier enforced; code single-use; state/nonce mandatory and bound; secure exact-`redirect_uri` match **not** bypassable (trailing slash, fragment, case, userinfo, path traversal, extra query, subdomain-suffix all 400).
- **SAML controls genuinely non-bypassable:** opaque-token allowlist (~144-bit tokens, allowlisted local paths only) and InResponseTo single-use binding; HMAC construction correct (constant-time compare, no length-extension, fail-closed on missing signature).
- **Go/PHP parser differentials real and runtime-backed** (verified via `go run`/`php -r`); secure controls resisted `//`, `/\`, `%2f`, control-char and userinfo bypass attempts.
- **nginx vuln reflections + query-surface map allowlist** robust (blocks `//`, `\`, `%2f`, `@`, `:`); Apache rewrite allowlist, RedirectMatch, ProxyPreserveHost header-safe pinning all sound.
- **Learning platform leak-free:** 0/161 case_ids and 0 expected-labels in the rendered `/academy` HTML or served notes; `count("vulnerable")==count("mode=vulnerable")`==2; self-grading purely browser-local (no server endpoint); no XSS sinks (`html.escape`, no `innerHTML`/`eval`); 35 unique challenge ids, none colliding with a case_id.
- **Loopback fetch-preview SSRF allowlist safe:** http-only, host ∈ {localhost,127.0.0.1}, port ∈ core service ports only (excludes all sidecars), rejects control/whitespace/backslash, forces 127.0.0.1, revalidates every hop, 6-hop cap. No bypass to non-lab hosts.
- **No real secrets** in the repo (only the clearly-labeled synthetic SAML HMAC and non-exchangeable OAuth markers). Ports collision-free.

---

## Recommended resolution order (audit step 2)

1. **H1** (Apache enc-safe control — a mislabeled case) and **M1/M3/M6** (make the OAuth2/SAML/dom recipes executable + fix `saml-unsolicited` parameter) — these are the ground-truth-integrity items that block using the lab as a scanner baseline.
2. **H2** (precision inflation) and **M9** (saml route-collision mapping) + **M10** (sink_bound flag) — evaluator correctness.
3. **H3/M2** (PHP containment doc + SAML signature-mechanism wording) — truthfulness of advertised mechanisms.
4. **M4/M5/L6** (test-gap + evidence/browser-flag labeling), **L1/L2** (SAML robustness).
5. **M7/M8/L3/L7** (wheel completeness, containerize the 5 new services, skip→fail CI guard, pin versions) — deployability/supply-chain.

Each fix must be re-verified independently (and H1/M1 need a live run, not just CI green).

---

## Resolution dispositions (Phase 2 — independent verification)

The findings above are the **historical audit record** and are left unchanged.
Remediation and an independent re-verification pass were performed afterward
(see `docs/SECURITY_RESOLUTION.md` for full evidence). Summary of final status:

| Finding | Status | Independently verified by |
|---|---|---|
| H1 Apache enc-safe | RESOLVED | Live apache2 run + **load-bearing check** (revert → literal `//` gives 302 → test fails; restore → 400) |
| H2 precision inflation | RESOLVED | Live: 1 TP + 10 unmapped-confirmed → headline precision 0.0909 (was 1.0) |
| H3 PHP containment | RESOLVED | Live php 8.3 service: external dest → 400 on all routes; weak-validator weakness still demonstrable (302 to off-origin sink) |
| M1 OAuth2 recipes | RESOLVED | Live ASGI: 4 vuln → 302 to attacker host, 2 safe → 400 for the correct `invalid_redirect_uri`/`invalid_post_logout_redirect_uri` reason |
| M2 SAML signing oracle | PARTIAL (honest) | Live: off-allowlist destinations refused before signing; synthetic-HMAC limitation documented, not overclaimed |
| M3 saml-unsolicited param | RESOLVED | Manifest: `parameter="RelayState"` |
| M4 nginx forwarded-host-safe | RESOLVED | Live nginx test: safe route strips header → backend 400 |
| M5 browser-only evidence | RESOLVED | Manifest: `browser_required=True` + `browser-navigation` on both cases |
| M6 dom-postmessage recipe | RESOLVED | Manifest: recipe url == case route `/client/postmessage-frame` |
| M7 wheel completeness | RESOLVED | Clean-venv wheel install; nginx `render_config` reads the packaged template from site-packages |
| M8 Compose integration | VERIFIED CI-ONLY | Docker daemon unavailable in the review env; all 13 published ports confirmed loopback-only statically; container run validated only by CI |
| M9 SAML route collision | RESOLVED | Manifest scan: 0 `(method,path)` and 0 `(method,path,parameter)` collisions across 161 cases |
| M10 sink_bound metadata | RESOLVED | 17 vulnerable sink-bound cases flagged; SAML vuln ACS routes correctly `sink_bound=False` (any-host) |
| L1 XML entity expansion | RESOLVED | Live: DOCTYPE/ENTITY + oversized decoded input rejected before ElementTree |
| L2 non-ASCII signature | RESOLVED | Live: non-ASCII signature → 403 (fails closed, no 500) |
| L3 CI skip→fail | RESOLVED | Live: `ACADEMY_REQUIRE_RUNTIMES=1` turns a missing-runtime skip into `pytest.fail` |
| L4 duplicate controls | CLOSED (intentional semantic reuse) | Independent catalogue review confirmed separate vulnerable behaviors/routes and OAuth match modes; shared strict controls remain mapped and tested. See `docs/SECURITY_RESOLUTION.md`. |
| L5 Apache origin regex | RESOLVED | Origin interpolated via `re.escape` in the RewriteCond |
| L6 over-broad browser tags | RESOLVED | Narrowed to the specific browser-only cases; HTTP-detectable cases no longer tagged |
| L7 supply-chain pinning | RESOLVED | 8 GitHub Actions pinned to commit SHAs; 14 image `FROM`s pinned to digests; `python:3.13`→`3.12` aligned to the CI-tested matrix |

**Not independently re-verifiable in this environment:** M8 container runtime (Docker
daemon down → CI-only), ASP.NET runtime cases (.NET 10 SDK absent → 3 local skips;
CI provisions it). The new image-digest pins are validated by the CI Compose build.

