# Test matrix

The ground-truth catalogue is maintained in `redirect_academy/manifest.py`. It is intentionally local-only and is not served by the application.

## Redirect mechanisms

| Family | Route | Input | Expected behaviour |
|---|---|---|---|
| HTTP Location | `/redirect/raw` | `url` | Direct 302 to supplied destination |
| Method-specific redirects | `/redirect/head`, `/redirect/put`, `/redirect/patch`, `/redirect/delete` | `next` query or JSON field | 302 for HEAD (empty body), 307 for PUT, 308 for PATCH, 303 for DELETE; inspect the first response without following |
| Safe method controls | `/redirect/head-safe`, `/redirect/put-safe`, `/redirect/patch-safe`, `/redirect/delete-safe` | Matching method input | Rejects external destinations; accepts validated same-origin paths |
| Alternate status | `/redirect/status/{301,302,303,307,308}` | `url` | Emits selected redirect status and Location |
| Refresh | `/redirect/refresh` | `url` | HTTP 200 with Refresh header |
| Meta refresh | `/redirect/meta` | `url` | HTML meta refresh navigates browser |
| JavaScript | `/redirect/js`, `/redirect/js-assign`, `/redirect/js-replace` | `url` | Browser navigation via href/assign/replace |
| Window open | `/redirect/window-open` | `url` | Opens destination after a user click |
| Fixed alias control | `/redirect/alias-safe` | common redirect aliases | Ignores all supplied redirect aliases |
| Fixed status control | `/redirect/status-safe/{status_code}` | `url` | Preserves selected status but redirects only to `/dashboard` |
| Secure JS navigation | `/redirect/js-safe`, `/redirect/window-open-safe` | `url` | Accepts only a validated same-origin relative path |
| Secure Refresh/meta | `/redirect/refresh-safe`, `/redirect/meta-safe` | `url` | Rejects destinations outside the exact portal origin |
| `/validation/strict` | `url` | Rejects weak-validator bypass inputs; accepts exact portal origin or clean relative paths |

## Input surfaces

| Surface | Route | Input |
|---|---|---|
| Query parameter | `/redirect/raw`, `/redirect/next` | URL parameter |
| POST form | `/redirect/post` | `next` form field |
| POST JSON | `/redirect/json` | `destination` JSON field |
| HEAD redirect | `/redirect/head` | `next` query value; 302 with no response body |
| PUT redirect | `/redirect/put` | `next` JSON field; 307 preserves method when followed |
| PATCH redirect | `/redirect/patch` | `next` JSON field; 308 preserves method when followed |
| DELETE redirect | `/redirect/delete` | `next` query value; 303 changes the follow-up request to GET |
| Secure method controls | `/redirect/{head,put,patch,delete}-safe` | Matching query or JSON field |
| Path segment | `/redirect/path/{destination}` | URL in path |
| Proxy header | `/redirect/header` | `X-Forwarded-Host`, optional `X-Forwarded-Proto` |
| Referer header | `/redirect/referer` | `Referer` |
| Forwarded header | `/redirect/forwarded` | `Forwarded` host directive |
| Host header | `/redirect/host` | `Host` |
| Proxy rewrite header | `/redirect/original-url` | `X-Original-URL` |
| Cookie | `/redirect/cookie` | `redirect_to` cookie |
| Login/logout flow | `/auth/login`, `/auth/logout` | `return_to`, `continue` |
| HTTP parameter pollution | `/redirect/hpp` | repeated `next` values; first checked, last used |
| Array parameter | `/redirect/array` | `next[]` |
| Secure POST form/JSON | `/redirect/post-safe`, `/redirect/json-safe` | `next`, `destination` | Rejects external values; accepts clean local paths |
| Secure path | `/redirect/path-safe/{destination:path}` | path segment | Treats input only as a local path; rejects URL-like paths |
| Secure header/cookie | `/redirect/*-safe` | forwarding, Host, Referer, Forwarded, X-Original-URL, cookie | Ignores untrusted input and returns to a fixed local route |
| Secure HPP/array | `/redirect/hpp-safe`, `/redirect/array-safe` | repeated `next`, `next[]` | Rejects ambiguous parameter shapes |

## Validator mistakes

| Route | Mistake | Example class |
|---|---|---|
| `/account/continue` | Raw string `startswith` | Userinfo/authority confusion |
| `/navigation/external` | Host text substring | Trusted string in query/path |
| `/partners/launch` | Suffix check without boundary | `evil.localhost` |
| `/identity/return` | Unstructured netloc suffix check | Hostname/port suffix confusion |
| `/session/continue` | Broad regex over authority text | Lookalike host accepted |
| `/account/finish` | Decode/validate order mismatch | Double-encoded authority |
| `/settings/continue` | Strips ASCII controls before a raw prefix check | Tab/newline inside the authority text |
| `/partners/open` | ASCII-only denylist | U+3002 host separator normalization |
| `/assets/preview` | Accepts numeric host strings as internal IDs | Alternate IPv4 integer notation |
| `/continue/path` | Rejects `//` but not backslash normalization | Browser URL parser difference |

## Python `urllib.parse` semantics

| Route | Parser behaviour | Expected result |
|---|---|---|
| `/framework/python/host-only` | Checks `.hostname` but ignores `.port` | Vulnerable: accepts a different local service port |
| `/framework/python/urljoin` | Passes a slash-prefixed value to `urljoin()` without rejecting `netloc` | Vulnerable: a `//host/path` reference replaces the base authority |
| `/framework/python/authority-safe` | Checks HTTP scheme, exact hostname, exact port and absence of userinfo | Safe: rejects other ports and userinfo |
| `/framework/python/relative-safe` | Requires a single-slash relative path and verifies the resolved origin | Safe: rejects network-path references and authority replacement |

This family tests Python's `urllib.parse` behaviour only. It is not a cross-runtime conformance claim. Node.js, Java, ASP.NET Core and Spring Boot have separate runtime-backed families with their own runtimes and regression evidence.

## Node.js legacy URL parser versus WHATWG URL

Node.js cases run on the separate sidecar origin `http://localhost:8185` using the real Node runtime and built-in modules.

| Route | Parser behaviour | Expected result |
|---|---|---|
| `/framework/node/legacy-triple-slash` | Legacy `url.parse()` sees an empty hostname for `http:///localhost:8183/collect`; fixture accepts only the exact local sink pathname | Vulnerable: raw `Location` is normalized by the browser to `http://localhost:8183/collect` |
| `/framework/node/legacy-quad-slash` | Same empty-host mistake for `http:////localhost:8183/collect` | Vulnerable: browser normalization reaches the controlled sink |
| `/framework/node/whatwg-triple-safe` | Uses `new URL()` and checks exact sidecar origin | Safe: rejects the normalized sink origin |
| `/framework/node/whatwg-quad-safe` | Uses `new URL()` and checks exact sidecar origin | Safe: rejects the normalized sink origin |
| `/framework/node/compare` | Diagnostic JSON containing the parser outputs | Not a redirect test case |

The vulnerable routes are path-constrained to the local sink and do not accept arbitrary external hosts. The tests assert the parser differential using Node itself; Playwright separately verifies browser navigation. Node.js's current documentation classifies `url.parse()` as deprecated and recommends the WHATWG API for untrusted input.

## Browser-side sources

| Route | Source | Sink |
|---|---|---|
| `/client/query` | `location.search` | `location.assign` |
| `/client/hash` | `location.hash` | `location.replace` |
| `/client/referrer` | `document.referrer` | `location.href` |
| `/client/window-name` | `window.name` | `location.assign` |
| `/client/postmessage-frame` | `message` event | `location.href` |
| `/client/query-safe`, `/client/hash-safe`, `/client/referrer-safe`, `/client/window-name-safe` | DOM source | `location.*` | Validates same-origin relative paths |
| `/client/postmessage-frame-safe` | `message` event | `location.href` | Checks sender origin and validates the destination |

## Authentication and chaining

| Service / route | Description |
|---|---|
| IDP `/authorize?mode=vulnerable` | Weak OAuth `redirect_uri` prefix validation and synthetic non-exchangeable code marker |
| IDP `/authorize?mode=secure` | Exact registered OAuth authorization redirect URI matching |
| IDP `/logout` (default training mode) | OIDC RP-Initiated Logout: weak prefix validation of `post_logout_redirect_uri` |
| IDP `/logout?mode=secure` | Exact registered post-logout URI matching; requires the lab-only non-JWT hint marker |
| Portal `/saml/acs` | Unvalidated SAML-style `RelayState` |
| Portal `/saml/acs-safe` | RelayState limited to exact registered local routes |
| Portal `/chain/start` | Two internal redirects followed by the external destination |
| Portal `/chain/start-safe` | Two internal redirects, with destination validation on every hop |
| Portal `/fetch/preview` | Server fetch follows redirects only within the allowlisted loopback services/ports |

## Safe controls

- `/account/home`: ignores user input and returns to `/dashboard`.
- `/partners/logout`: always goes to one fixed partner route; the supplied destination is ignored.
- `/account/continue-safe`: accepts a clean same-origin relative path only.
- `/navigation/approved`: compares against exact complete destination strings.
- `/navigation/deny`: always rejects the destination.
- `/framework/python/authority-safe`: accepts only the configured portal scheme, hostname and port, without userinfo.
- `/framework/python/relative-safe`: accepts clean same-origin relative references and verifies the resolved origin.
- `/redirect/post-safe`, `/redirect/json-safe`, `/redirect/path-safe`, `/redirect/hpp-safe` and `/redirect/array-safe`: validate body/path input and reject ambiguous query shapes.
- `/redirect/header-safe`, `/redirect/host-safe`, `/redirect/referer-safe`, `/redirect/forwarded-safe`, `/redirect/original-url-safe` and `/redirect/cookie-safe`: ignore client-controlled authority/header/cookie inputs.
- `/auth/login-safe` and `/auth/logout-safe`: accept only clean same-origin relative return targets.
- `/redirect/refresh-safe` and `/redirect/meta-safe`: validate before emitting Refresh or meta-refresh navigation.
- `/redirect/alias-safe` ignores all common redirect parameter aliases; `/redirect/status-safe/{status_code}` preserves HTTP status while using a fixed local destination.
- `/validation/strict` applies a strict same-origin policy across the weak prefix, substring, suffix, regex, decode-order, Unicode, numeric-host and backslash families.
- `/redirect/js-safe`, `/redirect/window-open-safe` and `/client/*-safe`: validate browser navigation; the postMessage receiver also requires the sender origin to match.
- `/validation/strict`: shared strict control for the weak validator families; `/saml/acs-safe` limits RelayState to exact registered local routes; `/chain/*-safe` revalidates destination authority across every hop.
- Node.js `/framework/node/whatwg-triple-safe` and `/framework/node/whatwg-quad-safe`: reject destinations after WHATWG canonicalization.
- IDP `/authorize?mode=secure`: only the exact registered callback URI is accepted.
- IDP `/logout?mode=secure`: only the exact registered post-logout URI is accepted, with the lab-only hint marker.

The OIDC logout route models only the post-logout redirect parameter and validation decision. Its `id_token_hint` is a fixed synthetic marker, not a JWT; the route does not authenticate a session, perform logout notifications, or implement full OpenID Provider behaviour. For the normative parameter and exact-match requirement, see the [OpenID Connect RP-Initiated Logout specification](https://openid.net/specs/openid-connect-rpinitiated-1_0-final.html).

A strong scanner should discover true redirect behaviour, prove whether the destination is input-controlled, distinguish server and browser sinks, and avoid treating fixed external navigation as an open redirect.


## Java 21 `java.net.URI` semantics

Java cases run on the separate sidecar origin `http://localhost:8186` using the real JDK 21 `java.net.URI` and `URI.resolve()` implementations.

| Route | Parser behaviour | Expected result |
|---|---|---|
| `/framework/java/uri-host-only` | Checks `URI.getHost()` but omits the application-origin port comparison; a fixture guard permits only the configured sink port and rejects user-info | Vulnerable: the known different-origin Academy sink port passes, while unrelated localhost ports are rejected |
| `/framework/java/uri-resolve` | Treats non-absolute references as relative and resolves them against the Java origin | Vulnerable: a network-path reference replaces the base authority with the local sink authority |
| `/framework/java/exact-origin-safe` | Checks scheme, host, exact port and absence of userinfo | Safe: rejects the sink port |
| `/framework/java/relative-safe` | Rejects absolute and authority-bearing references, backslashes and controls, then verifies the resolved origin | Safe: rejects network-path authority replacement and accepts `/dashboard` |

These routes are runtime-backed Java 21 fixtures, not Python reimplementations of Java parsing. The vulnerable routes are deliberately constrained to the local sink and are not general external redirectors.


## ASP.NET Core (.NET 10)

| Case family | Vulnerable route | Secure counterpart | Runtime evidence |
|---|---|---|---|
| Host-only authority check | `/framework/aspnet/host-only` | `/framework/aspnet/exact-origin-safe` | .NET `Uri` scheme/host/path checks omit the application-origin port comparison; a fixture guard still limits the target to the configured sink port |
| Relative network path | `/framework/aspnet/relative-prefix` | `/framework/aspnet/relative-safe` | ASP.NET Core redirect result receives a network-path reference vs strict single-rooted path |

The sidecar listens on `localhost:8187`. Vulnerable examples only redirect to the controlled Academy sink.

## Spring Boot 4.2.1 / Spring MVC

| Case family | Vulnerable route | Secure counterpart | Runtime evidence |
|---|---|---|---|
| Raw prefix and user-info authority confusion | `/framework/spring/prefix-authority` | `/framework/spring/exact-origin-safe` | Raw trusted prefix vs parsed `URI` user-info, host and port |
| Relative network path | `/framework/spring/relative-prefix` | `/framework/spring/relative-safe` | Spring MVC redirect response receives a network-path reference vs strict relative-path validation |

The sidecar listens on `localhost:8188`. Vulnerable examples only redirect to the controlled Academy sink. The Spring app is built with Spring Boot 4.2.1 and the `spring-boot-starter-webmvc` dependency.
