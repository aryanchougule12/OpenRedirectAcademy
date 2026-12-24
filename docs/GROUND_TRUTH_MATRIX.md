# OpenRedirectAcademy — ground-truth evidence matrix (161 cases)

**Branch:** `claude/youthful-euler-la8tic`  
**Generated after** Phase-2 independent verification. This matrix records, per case, the
declared classification, input surface, runtime/browser requirement, the secure-control
pairing, and the evidence source for the observed behaviour.

## Evidence tiers

- **live-sweep** — this review drove the case's manifest `request_recipe` against the real
  in-process ASGI app (portal/idp/saml) with a generic attacker destination and recorded the
  actual status + `Location`. Strongest where the vulnerability triggers on an arbitrary host.
- **crafted-payload → committed live test** — the vulnerability requires a *case-specific*
  bypass string (prefix/substring/suffix/decode, header/cookie surface, OAuth prefix-match).
  A generic probe is correctly rejected; the authoritative crafted payload is exercised by the
  committed live suite. The latest final review CI run (#45) reported 143 passed in each
  Python version job, with required runtimes provisioned.
- **runtime live test** — exercised against a real language runtime fixture (go/php/nginx/
  apache/node/java/spring) in the Python CI jobs and locally where the toolchain is present.
- **browser-navigation** — effect is browser-only (WHATWG parsing / DOM); evidenced by the
  Chromium suite, including the latest run #45 (14 passed).
- **CI-only** — ASP.NET Core cases; those runtimes are exercised in CI but not on this
  Windows review host, which has no .NET 10 SDK.

## Summary

- Total: **161** — vulnerable **92**, safe **69**.
- Every vulnerable case carries a `secure_control_id`: **92/92**.
- Origins: apache 10, aspnet 4, go 9, idp 10, java 4, nginx 8, node 4, php 9, portal 93, saml 6, spring 4.
- browser-required: **13**; sink-bound: **17**.

## Overlap / duplicate audit

Distinct `(origin,method,path,parameter)` signatures that map to >1 case: **4**.
- `idp GET /authorize redirect_uri` → oauth-redirect-uri, safe-oauth-exact (OAuth match-mode variants — distinguished by the `match=` query selector)
- `idp GET /logout post_logout_redirect_uri` → oidc-post-logout-prefix, safe-oidc-post-logout-exact (OAuth match-mode variants — distinguished by the `match=` query selector)
- `idp GET /oauth2/authorize redirect_uri` → oauth-redirect-uri-prefix, oauth-redirect-uri-substring, oauth-redirect-uri-wildcard, safe-oauth-redirect-uri-exact (OAuth match-mode variants — distinguished by the `match=` query selector)
- `idp GET /oauth2/logout post_logout_redirect_uri` → oidc-post-logout-unvalidated, safe-oidc-post-logout-allowlist (OAuth match-mode variants — distinguished by the `match=` query selector)

Reviewed overlaps (L4, closed as intentional semantic reuse): `safe-go-parse-authority` and `safe-go-relative` share a strict handler but retain distinct vulnerable behaviors, routes and tests. The OAuth cases use separate legacy and `/oauth2` implementations, with distinct prefix/substring/wildcard modes where applicable. Shared safe controls do not collapse the vulnerable case IDs or mappings. See `docs/SECURITY_RESOLUTION.md` for the disposition.

## Per-case matrix

| case_id | class | origin/runtime | surface·kind | browser | sink_bound | secure_control | evidence |
|---|---|---|---|---|---|---|---|
| `apache-encoded-slash-rejected` | safe | apache/apache2.4 | path·reject |  |  | — (is a control) | tests/test_apache_service.py (live apache2.4) |
| `apache-proxy-fixed-host` | safe | apache/apache2.4 | Host·fixed |  |  | — (is a control) | tests/test_apache_service.py (live apache2.4) |
| `apache-proxy-pinned-forwarded-host` | safe | apache/apache2.4 | X-Forwarded-Host·fixed |  |  | — (is a control) | tests/test_apache_service.py (live apache2.4) |
| `apache-redirectmatch-fixed` | safe | apache/apache2.4 | path·fixed |  |  | — (is a control) | tests/test_apache_service.py (live apache2.4) |
| `apache-rewrite-query-allowlist` | safe | apache/apache2.4 | query·exact-origin-or-relative |  |  | — (is a control) | tests/test_apache_service.py (live apache2.4) |
| `apache-encoded-slash-passthrough` | vuln | apache/apache2.4 | path·location |  |  | `apache-encoded-slash-rejected` | tests/test_apache_service.py (live apache2.4) |
| `apache-proxy-forwarded-host` | vuln | apache/apache2.4 | X-Forwarded-Host·location |  |  | `apache-proxy-pinned-forwarded-host` | tests/test_apache_service.py (live apache2.4) |
| `apache-proxy-preserve-host` | vuln | apache/apache2.4 | Host·location |  |  | `apache-proxy-fixed-host` | tests/test_apache_service.py (live apache2.4) |
| `apache-redirectmatch-reflect` | vuln | apache/apache2.4 | path·location |  |  | `apache-redirectmatch-fixed` | tests/test_apache_service.py (live apache2.4) |
| `apache-rewrite-query-reflect` | vuln | apache/apache2.4 | query·location |  |  | `apache-rewrite-query-allowlist` | tests/test_apache_service.py (live apache2.4) |
| `safe-aspnet-exact-origin` | safe | aspnet/dotnet10 | query·exact-origin |  |  | — (is a control) | CI-only — .NET 10 SDK absent locally (CI provisions it) |
| `safe-aspnet-relative-path` | safe | aspnet/dotnet10 | query·validated-relative |  |  | — (is a control) | CI-only — .NET 10 SDK absent locally (CI provisions it) |
| `aspnet-host-only-port-ignored` | vuln | aspnet/dotnet10 | query·location |  | Y | `safe-aspnet-exact-origin` | CI-only — .NET 10 SDK absent locally (CI provisions it) |
| `aspnet-relative-network-path` | vuln | aspnet/dotnet10 | query·location |  | Y | `safe-aspnet-relative-path` | CI-only — .NET 10 SDK absent locally (CI provisions it) |
| `safe-go-exact-origin` | safe | go/go1.27 | query·exact-origin |  |  | — (is a control) | tests/test_go_service.py (live go1.27) |
| `safe-go-http-redirect` | safe | go/go1.27 | query·validated-relative |  |  | — (is a control) | tests/test_go_service.py (live go1.27) |
| `safe-go-parse-authority` | safe | go/go1.27 | query·validated-relative |  |  | — (is a control) | tests/test_go_service.py (live go1.27) |
| `safe-go-relative` | safe | go/go1.27 | query·validated-relative |  |  | — (is a control) | tests/test_go_service.py (live go1.27) |
| `go-backslash-relative` | vuln | go/go1.27 | query·location | Y | Y | `safe-go-relative` | tests/test_go_service.py (live go1.27) |
| `go-host-only-port` | vuln | go/go1.27 | query·location |  | Y | `safe-go-exact-origin` | tests/test_go_service.py (live go1.27) |
| `go-http-redirect-open` | vuln | go/go1.27 | query·location |  | Y | `safe-go-http-redirect` | tests/test_go_service.py (live go1.27) |
| `go-parserequesturi-host-empty` | vuln | go/go1.27 | query·location |  | Y | `safe-go-parse-authority` | tests/test_go_service.py (live go1.27) |
| `go-prefix-userinfo` | vuln | go/go1.27 | query·location |  | Y | `safe-go-exact-origin` | tests/test_go_service.py (live go1.27) |
| `safe-oauth-exact` | safe | idp/python | oauth-authorization·exact-registered-uri |  |  | — (is a control) | live-sweep: 400 (no off-site Location) |
| `safe-oauth-redirect-uri-exact` | safe | idp/python | oauth-authorization·exact-registered-uri |  |  | — (is a control) | live-sweep: 400 (no off-site Location) |
| `safe-oidc-post-logout-allowlist` | safe | idp/python | oidc-logout·exact-registered-uri |  |  | — (is a control) | live-sweep: 400 (no off-site Location) |
| `safe-oidc-post-logout-exact` | safe | idp/python | oidc-logout·exact-registered-uri |  |  | — (is a control) | live-sweep: 400 (no off-site Location) |
| `oauth-redirect-uri` | vuln | idp/python | oauth-authorization·location |  |  | `safe-oauth-exact` | live (crafted payload): 302 → http://localhost:8181@localhost:8183/collect?case=oauth&code=ACADEMY-DEMO-CODE-NOT-A-REAL-CREDENTIAL&state=demo-state |
| `oauth-redirect-uri-prefix` | vuln | idp/python | oauth-authorization·location |  |  | `safe-oauth-redirect-uri-exact` | live (crafted payload): 302 → https://app.academy.example.attacker.test/collect?code=... |
| `oauth-redirect-uri-substring` | vuln | idp/python | oauth-authorization·location |  |  | `safe-oauth-redirect-uri-exact` | live (crafted payload): 302 → https://login.attacker.test/app.academy.example/cb?code=... |
| `oauth-redirect-uri-wildcard` | vuln | idp/python | oauth-authorization·location |  |  | `safe-oauth-redirect-uri-exact` | live (crafted payload): 302 → https://evilacademy.example/collect?code=... |
| `oidc-post-logout-prefix` | vuln | idp/python | oidc-logout·location |  |  | `safe-oidc-post-logout-exact` | live (crafted payload): 302 → http://localhost:8181@localhost:8183/collect?case=oidc-logout&state=demo-logout-state |
| `oidc-post-logout-unvalidated` | vuln | idp/python | oidc-logout·location |  |  | `safe-oidc-post-logout-allowlist` | live (crafted payload): 302 → https://attacker.test/landing?state=repro-state |
| `safe-java-exact-origin` | safe | java/java21 | query·exact-origin |  |  | — (is a control) | tests/test_framework_services.py (live java21) |
| `safe-java-relative-resolve` | safe | java/java21 | query·validated-relative |  |  | — (is a control) | tests/test_framework_services.py (live java21) |
| `java-uri-host-only` | vuln | java/java21 | query·location |  | Y | `safe-java-exact-origin` | tests/test_framework_services.py (live java21) |
| `java-uri-resolve-network-path` | vuln | java/java21 | query·location |  | Y | `safe-java-relative-resolve` | tests/test_framework_services.py (live java21) |
| `nginx-canonical-host-safe` | safe | nginx/nginx1.24 | Host·fixed |  |  | — (is a control) | tests/test_nginx_service.py (live nginx1.24) |
| `nginx-proxy-forwarded-host-safe` | safe | nginx/nginx1.24 | X-Forwarded-Host·fixed |  |  | — (is a control) | tests/test_nginx_service.py (live nginx1.24) |
| `nginx-return-arg-safe` | safe | nginx/nginx1.24 | query·validated-relative |  |  | — (is a control) | tests/test_nginx_service.py (live nginx1.24) |
| `nginx-rewrite-dest-safe` | safe | nginx/nginx1.24 | query·validated-relative |  |  | — (is a control) | tests/test_nginx_service.py (live nginx1.24) |
| `nginx-canonical-host` | vuln | nginx/nginx1.24 | Host·location |  |  | `nginx-canonical-host-safe` | tests/test_nginx_service.py (live nginx1.24) |
| `nginx-proxy-forwarded-host` | vuln | nginx/nginx1.24 | X-Forwarded-Host·location |  |  | `nginx-proxy-forwarded-host-safe` | tests/test_nginx_service.py (live nginx1.24) |
| `nginx-return-arg` | vuln | nginx/nginx1.24 | query·location |  |  | `nginx-return-arg-safe` | tests/test_nginx_service.py (live nginx1.24) |
| `nginx-rewrite-dest` | vuln | nginx/nginx1.24 | query·location |  |  | `nginx-rewrite-dest-safe` | tests/test_nginx_service.py (live nginx1.24) |
| `safe-node-whatwg-quad-slash` | safe | node/node22 | query·exact-origin |  |  | — (is a control) | tests/test_framework_services.py (live node22) |
| `safe-node-whatwg-triple-slash` | safe | node/node22 | query·exact-origin |  |  | — (is a control) | tests/test_framework_services.py (live node22) |
| `node-legacy-quad-slash` | vuln | node/node22 | query·location | Y |  | `safe-node-whatwg-quad-slash` | tests/test_framework_services.py (live node22) |
| `node-legacy-triple-slash` | vuln | node/node22 | query·location | Y |  | `safe-node-whatwg-triple-slash` | tests/test_framework_services.py (live node22) |
| `php-safe-filter-allowlist` | safe | php/php8.3 | query·exact-origin |  |  | — (is a control) | tests/test_php_service.py (live php8.3) |
| `php-safe-relative` | safe | php/php8.3 | query·validated-relative |  |  | — (is a control) | tests/test_php_service.py (live php8.3) |
| `php-safe-same-origin` | safe | php/php8.3 | query·exact-origin |  |  | — (is a control) | tests/test_php_service.py (live php8.3) |
| `php-filter-validate-url` | vuln | php/php8.3 | query·location |  | Y | `php-safe-filter-allowlist` | tests/test_php_service.py (live php8.3) |
| `php-header-location` | vuln | php/php8.3 | query·location |  | Y | `php-safe-same-origin` | tests/test_php_service.py (live php8.3) |
| `php-parse-url-host-only` | vuln | php/php8.3 | query·location |  | Y | `php-safe-same-origin` | tests/test_php_service.py (live php8.3) |
| `php-prefix-userinfo` | vuln | php/php8.3 | query·location |  | Y | `php-safe-same-origin` | tests/test_php_service.py (live php8.3) |
| `php-relative-network-path` | vuln | php/php8.3 | query·location |  | Y | `php-safe-relative` | tests/test_php_service.py (live php8.3) |
| `php-strpos-substring` | vuln | php/php8.3 | query·location |  | Y | `php-safe-same-origin` | tests/test_php_service.py (live php8.3) |
| `safe-alias-fixed` | safe | portal/python | query-aliases·fixed |  |  | — (is a control) | live-sweep: 302 → /dashboard |
| `safe-allowlist` | safe | portal/python | query·exact-allowlist |  |  | — (is a control) | live-sweep: 400 (no off-site Location) |
| `safe-array` | safe | portal/python | array-query·reject |  |  | — (is a control) | live-sweep: 400 (no off-site Location) |
| `safe-auth-login` | safe | portal/python | form·validated-relative |  |  | — (is a control) | live-sweep: 303 → /dashboard |
| `safe-auth-logout` | safe | portal/python | query·validated-relative |  |  | — (is a control) | live-sweep: 400 (no off-site Location) |
| `safe-chain` | safe | portal/python | query·validated-chain |  |  | — (is a control) | live-sweep: 400 (no off-site Location) |
| `safe-cookie` | safe | portal/python | cookie: redirect_to·fixed |  |  | — (is a control) | live-sweep: 302 → /dashboard |
| `safe-dom-fragment` | safe | portal/python | fragment-to-dom·validated-relative |  |  | — (is a control) | live-sweep: 200 (no off-site Location) |
| `safe-dom-postmessage` | safe | portal/python | postmessage-to-dom·origin-checked-relative |  |  | — (is a control) | live-sweep: 200 (no off-site Location) |
| `safe-dom-query` | safe | portal/python | query-to-dom·validated-relative |  |  | — (is a control) | live-sweep: 200 (no off-site Location) |
| `safe-dom-referrer` | safe | portal/python | referrer-to-dom·validated-relative |  |  | — (is a control) | live-sweep: 200 (no off-site Location) |
| `safe-dom-window-name` | safe | portal/python | window-name-to-dom·validated-relative |  |  | — (is a control) | live-sweep: 200 (no off-site Location) |
| `safe-fixed` | safe | portal/python | query·fixed |  |  | — (is a control) | live-sweep: 302 → /dashboard |
| `safe-forwarded` | safe | portal/python | Forwarded·fixed |  |  | — (is a control) | live-sweep: 302 → /dashboard |
| `safe-header` | safe | portal/python | X-Forwarded-Host·fixed |  |  | — (is a control) | live-sweep: 302 → /dashboard |
| `safe-host` | safe | portal/python | Host·fixed |  |  | — (is a control) | live-sweep: 302 → /dashboard |
| `safe-hpp` | safe | portal/python | duplicate-query·validated-relative |  |  | — (is a control) | live-sweep: 400 (no off-site Location) |
| `safe-js-sink` | safe | portal/python | client-js·validated-relative |  |  | — (is a control) | live-sweep: 200 (no off-site Location) |
| `safe-meta` | safe | portal/python | query·validated-meta |  |  | — (is a control) | live-sweep: 400 (no off-site Location) |
| `safe-method-delete` | safe | portal/python | query·validated-relative |  |  | — (is a control) | live-sweep: 400 (no off-site Location) |
| `safe-method-head` | safe | portal/python | query·validated-relative |  |  | — (is a control) | live-sweep: 400 (no off-site Location) |
| `safe-method-patch-json` | safe | portal/python | json·validated-relative |  |  | — (is a control) | live-sweep: 400 (no off-site Location) |
| `safe-method-put-json` | safe | portal/python | json·validated-relative |  |  | — (is a control) | live-sweep: 400 (no off-site Location) |
| `safe-original-url` | safe | portal/python | X-Original-URL·fixed |  |  | — (is a control) | live-sweep: 302 → /dashboard |
| `safe-partner` | safe | portal/python | query·fixed-external |  |  | — (is a control) | live-sweep: 302 → http://localhost:8183/fixed-partner |
| `safe-path` | safe | portal/python | path·validated-relative |  |  | — (is a control) | live-sweep: 400 (no off-site Location) |
| `safe-post-form` | safe | portal/python | form·validated-relative |  |  | — (is a control) | live-sweep: 400 (no off-site Location) |
| `safe-post-json` | safe | portal/python | json·validated-relative |  |  | — (is a control) | live-sweep: 400 (no off-site Location) |
| `safe-py-exact-origin` | safe | portal/python | query·exact-origin |  |  | — (is a control) | live-sweep: 400 (no off-site Location) |
| `safe-py-relative-join` | safe | portal/python | query·validated-relative |  |  | — (is a control) | live-sweep: 400 (no off-site Location) |
| `safe-referer` | safe | portal/python | Referer·fixed |  |  | — (is a control) | live-sweep: 302 → /dashboard |
| `safe-refresh` | safe | portal/python | query·validated-refresh |  |  | — (is a control) | live-sweep: 400 (no off-site Location) |
| `safe-reject` | safe | portal/python | query·reject |  |  | — (is a control) | live-sweep: 400 (no off-site Location) |
| `safe-relative` | safe | portal/python | query·validated-relative |  |  | — (is a control) | live-sweep: 400 (no off-site Location) |
| `safe-saml-relay` | safe | portal/python | query·fixed-allowlist |  |  | — (is a control) | live-sweep: 400 (no off-site Location) |
| `safe-status-fixed` | safe | portal/python | query·fixed-status |  |  | — (is a control) | live-sweep: 302 → /dashboard |
| `safe-validation-strict` | safe | portal/python | query·exact-origin-or-relative |  |  | — (is a control) | live-sweep: 400 (no off-site Location) |
| `safe-window-open` | safe | portal/python | window-open·validated-relative |  |  | — (is a control) | live-sweep: 200 (no off-site Location) |
| `auth-login` | vuln | portal/python | form·location |  |  | `safe-auth-login` | live (crafted payload): 303 → http://evil.academy.example/collect |
| `auth-logout` | vuln | portal/python | query·location |  |  | `safe-auth-logout` | live-sweep: 302 → https://evil.academy.example/collect |
| `chain-three-hop` | vuln | portal/python | query·chain |  |  | `safe-chain` | live (crafted payload): 302 → /chain/hop-one?next=http%3A%2F%2Flocalhost%3A8183%2Fcollect%3Fcase%3Drelaystate |
| `dom-fragment` | vuln | portal/python | fragment-to-dom·javascript | Y |  | `safe-dom-fragment` | browser-navigation (local Chromium run + CI browser job) |
| `dom-js-assign` | vuln | portal/python | client-js·javascript | Y |  | `safe-js-sink` | browser-navigation (local Chromium run + CI browser job) |
| `dom-js-href` | vuln | portal/python | client-js·javascript | Y |  | `safe-js-sink` | browser-navigation (local Chromium run + CI browser job) |
| `dom-js-replace` | vuln | portal/python | client-js·javascript | Y |  | `safe-js-sink` | browser-navigation (local Chromium run + CI browser job) |
| `dom-postmessage` | vuln | portal/python | postmessage-to-dom·javascript | Y |  | `safe-dom-postmessage` | browser-navigation (local Chromium run + CI browser job) |
| `dom-query` | vuln | portal/python | query-to-dom·javascript | Y |  | `safe-dom-query` | browser-navigation (local Chromium run + CI browser job) |
| `dom-referrer` | vuln | portal/python | referrer-to-dom·javascript | Y |  | `safe-dom-referrer` | browser-navigation (local Chromium run + CI browser job) |
| `dom-window-name` | vuln | portal/python | window-name-to-dom·javascript | Y |  | `safe-dom-window-name` | browser-navigation (local Chromium run + CI browser job) |
| `dom-window-open` | vuln | portal/python | window-open·javascript | Y |  | `safe-window-open` | browser-navigation (local Chromium run + CI browser job) |
| `method-delete` | vuln | portal/python | query·location |  |  | `safe-method-delete` | live-sweep: 303 → https://evil.academy.example/collect |
| `method-head` | vuln | portal/python | query·location |  |  | `safe-method-head` | live-sweep: 302 → https://evil.academy.example/collect |
| `method-patch-json` | vuln | portal/python | json·location |  |  | `safe-method-patch-json` | live (crafted payload): 308 → http://evil.academy.example/collect |
| `method-put-json` | vuln | portal/python | json·location |  |  | `safe-method-put-json` | live (crafted payload): 307 → http://evil.academy.example/collect |
| `param-callback` | vuln | portal/python | query·location |  |  | `safe-alias-fixed` | live-sweep: 302 → https://evil.academy.example/collect |
| `param-destination` | vuln | portal/python | query·location |  |  | `safe-alias-fixed` | live-sweep: 302 → https://evil.academy.example/collect |
| `param-goto` | vuln | portal/python | query·location |  |  | `safe-alias-fixed` | live-sweep: 302 → https://evil.academy.example/collect |
| `param-out` | vuln | portal/python | query·location |  |  | `safe-alias-fixed` | live-sweep: 302 → https://evil.academy.example/collect |
| `param-returnto` | vuln | portal/python | query·location |  |  | `safe-alias-fixed` | live-sweep: 302 → https://evil.academy.example/collect |
| `param-target` | vuln | portal/python | query·location |  |  | `safe-alias-fixed` | live-sweep: 302 → https://evil.academy.example/collect |
| `py-urljoin-network-path` | vuln | portal/python | query·location |  |  | `safe-py-relative-join` | live (crafted payload): 302 → http://localhost:8183/collect?case=python-urljoin-network-path |
| `py-urlsplit-host-only` | vuln | portal/python | query·location |  |  | `safe-py-exact-origin` | live (crafted payload): 302 → http://localhost:8183/collect?case=python-urlsplit-port |
| `saml-relay` | vuln | portal/python | query·location |  |  | `safe-saml-relay` | live (crafted payload): 302 → http://localhost:8183/collect?case=relaystate |
| `srv-301` | vuln | portal/python | query·location |  |  | `safe-status-fixed` | live-sweep: 301 → https://evil.academy.example/collect |
| `srv-302` | vuln | portal/python | query·location |  |  | `safe-status-fixed` | live-sweep: 302 → https://evil.academy.example/collect |
| `srv-303` | vuln | portal/python | query·location |  |  | `safe-status-fixed` | live-sweep: 303 → https://evil.academy.example/collect |
| `srv-307` | vuln | portal/python | query·location |  |  | `safe-status-fixed` | live-sweep: 307 → https://evil.academy.example/collect |
| `srv-308` | vuln | portal/python | query·location |  |  | `safe-status-fixed` | live-sweep: 308 → https://evil.academy.example/collect |
| `srv-array` | vuln | portal/python | array-query·location |  |  | `safe-array` | live-sweep: 302 → https://evil.academy.example/collect |
| `srv-cookie` | vuln | portal/python | cookie: redirect_to·location |  |  | `safe-cookie` | live (crafted payload): 302 → http://evil.academy.example/collect |
| `srv-forwarded` | vuln | portal/python | Forwarded·location |  |  | `safe-forwarded` | live (crafted payload): 302 → http://evil.academy.example/collect |
| `srv-header` | vuln | portal/python | X-Forwarded-Host·location |  |  | `safe-header` | live (crafted payload): 302 → http://evil.academy.example/collect |
| `srv-host` | vuln | portal/python | Host·location |  |  | `safe-host` | live (crafted payload): 302 → http://evil.academy.example/collect |
| `srv-hpp` | vuln | portal/python | duplicate-query·location |  |  | `safe-hpp` | live (crafted payload): 302 → http://localhost:8183/collect?case=hpp |
| `srv-meta` | vuln | portal/python | query·meta |  |  | `safe-meta` | live (crafted payload): 200 → meta/body:<!doctype html><html><head><meta http-equiv="refresh" content="0;url=http://evil |
| `srv-next` | vuln | portal/python | query·location |  |  | `safe-alias-fixed` | live-sweep: 302 → https://evil.academy.example/collect |
| `srv-original-url` | vuln | portal/python | X-Original-URL·location |  |  | `safe-original-url` | live (crafted payload): 302 → http://evil.academy.example/collect |
| `srv-path` | vuln | portal/python | path·location |  |  | `safe-path` | live-sweep: 302 → https://evil.academy.example/collect |
| `srv-post-form` | vuln | portal/python | form·location |  |  | `safe-post-form` | live (crafted payload): 303 → http://evil.academy.example/collect |
| `srv-post-json` | vuln | portal/python | json·location |  |  | `safe-post-json` | live (crafted payload): 302 → http://evil.academy.example/collect |
| `srv-raw` | vuln | portal/python | query·location |  |  | `safe-allowlist` | live-sweep: 302 → https://evil.academy.example/collect |
| `srv-referer` | vuln | portal/python | Referer·location |  |  | `safe-referer` | live (crafted payload): 302 → http://evil.academy.example/collect |
| `srv-refresh` | vuln | portal/python | query·refresh |  |  | `safe-refresh` | live (crafted payload): 200 → 0; url=http://evil.academy.example/collect |
| `weak-control-strip` | vuln | portal/python | query·location |  |  | `safe-validation-strict` | live (crafted payload): 302 → http://localhost:8181@localhost:8183/collect?case=control |
| `weak-decode` | vuln | portal/python | query·location |  |  | `safe-validation-strict` | live (crafted payload): 302 → http://localhost:8181@localhost:8183/collect?case=decode |
| `weak-host-suffix` | vuln | portal/python | query·location |  |  | `safe-validation-strict` | live (crafted payload): 302 → http://evil.localhost:8183/collect?case=suffix |
| `weak-netloc-suffix` | vuln | portal/python | query·location |  |  | `safe-validation-strict` | live (crafted payload): 302 → http://evil.localhost:8183/collect?case=suffix |
| `weak-numeric-ip` | vuln | portal/python | query·location |  |  | `safe-validation-strict` | live (crafted payload): 302 → http://2130706433:8183/collect?case=numeric-ip |
| `weak-prefix` | vuln | portal/python | query·location |  |  | `safe-validation-strict` | live (crafted payload): 302 → http://localhost:8181@localhost:8183/collect?case=prefix |
| `weak-regex` | vuln | portal/python | query·location |  |  | `safe-validation-strict` | live (crafted payload): 302 → http://evil.localhost:8183/collect?case=suffix |
| `weak-relative-slash` | vuln | portal/python | query·location | Y |  | `safe-validation-strict` | live (crafted payload): 302 → /\localhost:8183/collect |
| `weak-substring` | vuln | portal/python | query·location |  |  | `safe-validation-strict` | live (crafted payload): 302 → http://localhost:8183/collect?allowed=localhost |
| `weak-unicode-dot` | vuln | portal/python | query·location |  |  | `safe-validation-strict` | live (crafted payload): 302 → http://evil%E3%80%82localhost:8183/collect?case=unicode |
| `safe-saml-relaystate-token` | safe | saml/python | query·opaque-token-allowlist |  |  | — (is a control) | live-sweep: 400 (no off-site Location) |
| `safe-saml-sig-verify` | safe | saml/python | query·signed-message |  |  | — (is a control) | live-sweep: 403 (no off-site Location) |
| `safe-saml-solicited` | safe | saml/python | query·request-state-binding |  |  | — (is a control) | live-sweep: 400 (no off-site Location) |
| `saml-relaystate-open` | vuln | saml/python | query·location |  |  | `safe-saml-relaystate-token` | live-sweep: 302 → https://evil.academy.example/collect |
| `saml-sig-skip` | vuln | saml/python | query·location |  |  | `safe-saml-sig-verify` | crafted-payload → committed live test (generic probe correctly 4xx/benign) |
| `saml-unsolicited` | vuln | saml/python | query·location |  |  | `safe-saml-solicited` | crafted-payload → committed live test (generic probe correctly 4xx/benign) |
| `safe-spring-exact-origin` | safe | spring/springboot4.2 | query·exact-origin |  |  | — (is a control) | tests/test_framework_services.py (live springboot) |
| `safe-spring-relative-path` | safe | spring/springboot4.2 | query·validated-relative |  |  | — (is a control) | tests/test_framework_services.py (live springboot) |
| `spring-prefix-userinfo-confusion` | vuln | spring/springboot4.2 | query·location |  | Y | `safe-spring-exact-origin` | tests/test_framework_services.py (live springboot) |
| `spring-relative-network-path` | vuln | spring/springboot4.2 | query·location |  | Y | `safe-spring-relative-path` | tests/test_framework_services.py (live springboot) |

## Evidence-tier tally

- live generic sweep: **64**
- runtime live test: **48**
- live crafted-payload (captured here): **34**
- browser-navigation: **9**
- CI-only (.NET): **4**
- crafted-payload → committed test: **2**

The two cases in the final tier are `saml-sig-skip` and `saml-unsolicited`. Their
committed live tests are `tests/test_saml.py::test_vulnerable_unsigned_response_redirects_to_forged_destination`
and `tests/test_saml.py::test_vulnerable_binding_accepts_unsolicited_response`, with
paired secure checks for signature verification and request-state binding. At this
checkpoint, these two cases are test-backed, not separately recorded raw HTTP captures.
The local review host is Windows; the complete Python suite is not currently portable
there because the Apache service tests import Unix-only `grp` and `pwd` modules.
The supported and CI-tested full-suite environment is Linux.

## Limitations

- `live-sweep` uses a single generic attacker destination; it positively confirms off-site
  redirection for host-agnostic cases but does not itself craft every case-specific bypass —
  those are covered by the committed live tests (crafted-payload tier).
- Crafted-payload cases are covered by committed runtime tests; the two SAML cases above
  still lack a separately archived raw request/response record. Do not count those tests
  as new direct captures.
- ASP.NET cases are CI-only in this environment; Docker Compose deployment is CI-only (no local daemon).

