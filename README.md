# Open Redirect Academy

A standalone, intentionally vulnerable, multi-origin lab for testing open-redirect discovery, injection surfaces, URL validation, HTTP-method redirect semantics, browser navigation, authentication redirect flows, and redirect chains. It is **independent of Redirectible**: the lab owns its routes, ground-truth catalogue, and regression tests.

> **Safety:** Run this lab only on a machine/network you control. By default all services bind to `127.0.0.1`. The Docker Compose file also publishes ports only on host loopback. Do not change those settings on a shared network. The OAuth provider uses a synthetic non-exchangeable marker, and the OIDC logout exercise uses a clearly labelled non-JWT test marker; there are no real users, credentials, access tokens, ID Tokens, or secrets.

## What is included

Four Python services plus Node.js, Java, ASP.NET Core and Spring Boot sidecars run on separate local origins:

| Service | Default origin | Purpose |
|---|---|---|
| Target portal | `http://localhost:8181` | Vulnerable and safe redirect endpoints, forms, client-side pages, discovery inventory |
| Synthetic identity provider | `http://localhost:8182` | OAuth authorization `redirect_uri` and OIDC logout `post_logout_redirect_uri` validation exercises |
| Controlled attacker sink | `http://localhost:8183` | Records synthetic browser/HTTP navigation events; never collects credentials |
| Simulated internal service | `http://localhost:8184` | Safe target for the redirect-following fetch-chain exercise |
| Node.js parser fixtures | `http://localhost:8185` | Real Node.js legacy `url.parse()` versus WHATWG `URL` parser exercises |
| Java URI parser fixtures | `http://localhost:8186` | Real Java 21 `URI` host-only validation and `URI.resolve()` network-path exercises |
| ASP.NET Core fixtures | `http://localhost:8187` | Real .NET 10 minimal API redirect validation, URI host/port checks and network-path handling |
| Spring Boot fixtures | `http://localhost:8188` | Real Spring Boot 4.2.1 / Spring MVC raw-prefix, URI user-info and relative-path validation |

The target portal is intentionally vulnerable. The attacker sink and internal service are local evidence/impact fixtures, not external destinations.

## Learning levels and difficulty

The numeric learning level groups related topics; `difficulty` is also emitted for every case by `redirect-academy manifest` and is used consistently in the catalogue.

The `/academy` page provides a guided local practice path with **35 exercises**, progressive hints, request recipes, evidence checklists, topic filters, mitigation examples unlocked by self-reported completion, and browser-local progress tracking. Completion is a learner note, not an automatic assessment. This curated learner path is separate from the 161-case evaluator manifest; it does not publish expected labels or scoring metadata.

| Learning level | Difficulty | Topics and methods |
|---|---|---|
| 0 – Fundamentals | **Easy** | Direct GET redirect parameters, relative and absolute targets, 301/302/303/307/308 |
| 1 – Injection and sinks | **Medium** | Refresh header, meta refresh, POST form, JSON body, path segment, `Host`, `X-Forwarded-Host`, `Forwarded`, `X-Original-URL`, `Referer`, redirect cookie, login/logout return targets |
| 2 – Validation and parameter handling | **Medium** | Prefix, substring, hostname suffix, netloc suffix, regex mistakes, HTTP parameter pollution, array parameters, and method-specific redirects using HEAD, PUT, PATCH and DELETE |
| 3 – Normalization and browser sources | **High** | Decode-then-validate, control stripping, Unicode dot, numeric IPv4, relative-path backslash handling, Python `urllib.parse` hostname/port and `urljoin` network-path handling, `location.href`, `assign`, `replace`, query, fragment, referrer, `window.name` |
| 4 – Application flows | **Hard** | SAML-style `RelayState`, OAuth authorization `redirect_uri`, OIDC RP-Initiated Logout `post_logout_redirect_uri`, Node.js legacy/WHATWG parser differentials, `postMessage` navigation, multi-hop redirect chain, redirect-following local fetch chain |
| 5 – Runtime parser semantics | **Hard** | Java 21 `URI` hostname-versus-port checks, network-path `URI.resolve()` authority replacement, exact-origin and relative-reference controls |
| 6 – Framework validation | **Hard** | ASP.NET Core .NET 10 host-only and network-path checks; Spring Boot 4.2.1 raw-prefix/user-info and network-path checks, each with secure counterparts |
| Controls | Matched to the relevant level | Fixed internal redirect, fixed external partner, exact-origin allowlist, strict relative-path handling, reject-all, exact OAuth/OIDC matching, Python and Node.js parser controls |

**Difficulty definitions:** Easy requires only a direct input-to-redirect relationship. Medium requires identifying the correct input surface or a common validation mistake. High requires reasoning about normalization, browser behaviour or parser boundaries. Hard requires multiple steps, browser confirmation, protocol context or redirect-chain reasoning. A case's difficulty is based on its learning level, not a claim that every exploit has equal complexity in every application.

The expanded catalogue contains **161 labelled cases**: 92 intentionally vulnerable cases and 69 safe controls. Expansion runtimes add real nginx 1.24 (8189) and Apache httpd 2.4 (8190) reverse-proxy redirect/normalization behaviour, Go 1.27 (8191) and PHP 8.3 (8192) URL-parser differentials, a standalone realistic OAuth2/OIDC authorization server mounted under `/oauth2` on the identity provider (state/nonce/PKCE and exact-vs-weak `redirect_uri` matching), and a SAML RelayState service (8193). These runtime-backed cases are exercised directly by the pytest suite and by the Compose smoke job. Related probes are grouped by `family_id`, so HTTP parameter aliases and status-code variants are not mistaken for independent vulnerability classes. Each exported record includes its runtime, browser requirement, expected evidence type, request recipe, and (where available) a matched secure-control case ID. OAuth authorization and OIDC logout exercises live on the identity-provider origin; Node.js parser exercises live on port 8185; Java parser exercises live on port 8186; ASP.NET Core exercises on 8187; and Spring Boot exercises on 8188. DOM and browser-normalization cases require a real browser. The OIDC logout route is a focused redirect-validation fixture, not a complete OpenID Provider logout implementation: its `id_token_hint` is a non-JWT marker, and no session is authenticated or ended. Counts are the lab's self-authored ground truth, not a claim of coverage of every framework or URL parser.

## Install on Kali Linux

The documented and fully tested environment is Linux (Kali/Debian locally and Ubuntu
GitHub Actions runners). Windows is not currently a supported full-suite platform:
the Apache integration tests depend on Unix-only Python modules, and the setup examples
below use POSIX shell commands. The project has not been validated on Windows.

Python 3.11 or newer is required for the four Python services. Node.js 22 or newer and JDK 21 or newer are required for the Node.js and Java parser families. The framework families use the .NET 10 SDK/runtime and Maven with JDK 21 for Spring Boot 4.2.1. These sidecars can be skipped in a minimal local environment without those toolchains; CI and Docker builds provide them. The Node sidecar uses only built-in Node modules; no npm dependencies are needed.

```bash
git clone <YOUR-OPEN-REDIRECT-ACADEMY-REPOSITORY-URL>
cd open-redirect-academy

python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev,browser]"
playwright install chromium
```

If system libraries for Chromium are missing on Kali/Debian, install them with:

```bash
playwright install-deps chromium
```

## Run the Python services and parser sidecars

```bash
redirect-academy serve
```

Or, without installing the console script:

```bash
python -m redirect_academy serve
```

Open `http://localhost:8181/` for the main discovery inventory. The Node.js parser exercise inventory is at `http://localhost:8185/`. Start it in a second terminal:

```bash
node redirect_academy/node_service/server.cjs
```

The four Python services run on ports 8181–8184; the Node.js sidecar runs on 8185. Start the Java sidecar in another terminal after compiling it:

```bash
mkdir -p .java-build
javac --add-modules jdk.httpserver -d .java-build redirect_academy/java_service/RedirectParserServer.java
java --add-modules jdk.httpserver -cp .java-build RedirectParserServer
```

The Java sidecar runs on port 8186. ASP.NET Core can be run with `ASPNETCORE_URLS=http://127.0.0.1:8187 dotnet run --project redirect_academy/aspnet_service/Academy.AspNet.csproj --no-launch-profile`. Spring Boot can be built and run with `mvn -f redirect_academy/spring_service/pom.xml package` followed by `java -jar redirect_academy/spring_service/target/open-redirect-academy-spring.jar`; its bundled `application.properties` binds to `127.0.0.1:8188` by default. Stop the sidecars with `Ctrl+C`. None of the parser/framework sidecars are included in the portal's redirect-following fetch allowlist.

Ports can be changed as a group:

```bash
redirect-academy serve --host 127.0.0.1 \
  --portal-port 8181 --idp-port 8182 --attacker-port 8183 --internal-port 8184
```

Do not bind to `0.0.0.0` for normal use. The `--host` override exists for container networking; host publication remains loopback-only in the supplied Compose file.

## Docker Compose

```bash
docker compose up --build
```

The host mappings are explicitly bound to `127.0.0.1`. Tear down with:

```bash
docker compose down
```

Run the full container smoke check (image builds, all thirteen HTTP health endpoints,
loopback-only host bindings, vulnerable and secure Python/Node/Java/ASP.NET Core/Spring Boot fixtures, and restart recovery) with:

```bash
bash scripts/compose_smoke.sh
```

## Release gate

For the complete local release sequence and separate GitHub repository setup, see [the GitHub setup guide](docs/GITHUB_SETUP.md). On a machine with all required toolchains, run `bash scripts/release_gate.sh`; it fails on missing prerequisites and unexpected skipped tests.

## Test the lab itself

Run the deterministic ground-truth and route-safety tests:

```bash
pytest -q
```

Run the browser integration tests separately:

```bash
pytest -q tests/test_browser_live.py
```

The Python, Node, Java, ASP.NET Core and Spring Boot live-service fixtures start their respective runtime services automatically when their toolchains are installed; otherwise, tests for the missing runtime are skipped explicitly. ASP.NET Core tests require the .NET 10 SDK; Spring Boot tests require Maven and JDK 21. Browser tests also require Playwright and Chromium; CI installs the required runtimes and browser dependencies.

Print the local ground-truth catalogue:

```bash
redirect-academy manifest > ground-truth.json
```

This is for validation and report comparison. The manifest is deliberately **not** exposed as an HTTP route, so a scanner cannot fetch the answer key from the target.

## Evaluate an external scanner run

The independent evaluator accepts case-labelled JSON results and writes JSON or Markdown scorecards without importing scanner code:

```bash
redirect-academy evaluate run-results.json --output reports/scorecard.json
redirect-academy evaluate run-results.json --format markdown --output reports/scorecard.md
```

Use `--http-only` unless browser-required cases were exercised with a real browser; use `--browser-enabled` only when that is true. See [docs/EVALUATOR.md](docs/EVALUATOR.md) for the input schema and metric definitions.

## Test Redirectible against the lab

Start the Academy in one terminal. In a second terminal (inside the Redirectible virtual environment), run individual tests before a full hunt.

### Basic HTTP redirect

```bash
redirectible scan 'http://localhost:8181/redirect/raw?url=%2Fdashboard' \
  --param url --trusted-base http://localhost:8181 --canary local --authorized \
  --out ./reports/academy-basic
```

### OpenID Connect post-logout redirect validation

The synthetic identity provider exposes `/logout` with `post_logout_redirect_uri`. The default training mode uses an origin-prefix check; secure mode requires the exact registered `http://localhost:8181/signed-out` URI. The fixed `id_token_hint` value shown in the inventory is only a lab marker, not an ID Token. This models the redirect-validation part of [OpenID Connect RP-Initiated Logout](https://openid.net/specs/openid-connect-rpinitiated-1_0-final.html), not its authentication or session lifecycle.

### Python `urllib.parse` authority and `urljoin` semantics

The Python-specific routes model two separate validation mistakes:

- `/framework/python/host-only?next=...` checks `urlsplit(value).hostname == "localhost"` but ignores the port. The local services share the hostname while using different ports, so this weak check accepts a destination at the controlled sink.
- `/framework/python/urljoin?next=...` accepts slash-prefixed input and then calls `urljoin()`. A network-path reference such as `//localhost:8183/collect` replaces the base authority instead of remaining on the portal origin.
- `/framework/python/authority-safe?next=...` is the paired strict control: it checks scheme, hostname, port and userinfo against the configured portal origin.
- `/framework/python/relative-safe?next=...` accepts only a single-slash relative path, rejects scheme/netloc/backslash/control-character input, and verifies that the resolved URL remains on the portal origin.

These cases are specific to the Python standard-library parser API used by this fixture. Python documents that `urlsplit()` does not validate input and that `urljoin()` may use an absolute or network-path reference's authority; see the [official `urllib.parse` documentation](https://docs.python.org/3/library/urllib.parse.html). They do not claim that the same input has identical behaviour across runtimes. Node.js, Java, ASP.NET Core and Spring Boot have independent runtime-backed families below.

### Node.js legacy URL parser versus WHATWG URL

The Node.js sidecar (`http://localhost:8185`) runs real Node.js code using built-in modules only. Start it as shown above before running manual scanner tests:

- `/framework/node/legacy-triple-slash` and `/framework/node/legacy-quad-slash` use legacy `url.parse()` and intentionally treat an empty parsed hostname as acceptable for a narrowly constrained local-sink path. The raw `Location` value is then interpreted by a browser's WHATWG URL parser, which resolves the apparent host to `localhost:8183`.
- `/framework/node/whatwg-triple-safe` and `/framework/node/whatwg-quad-safe` use `new URL()` and require the exact Node sidecar origin. Both malformed authority forms are rejected.
- `/framework/node/compare` returns the legacy and WHATWG parse results as a diagnostic response; it does not redirect.

The vulnerable routes are deliberately constrained to the local sink path and are not general external redirectors. Node.js documents that the legacy `url.parse()` algorithm is lenient, non-standard and prone to hostname-spoofing and userinfo parsing issues; the documentation directs users to the WHATWG `URL` API for untrusted input. See the [official Node.js URL documentation](https://nodejs.org/api/url.html). This is a Node.js runtime fixture, not a claim that all Node versions parse every malformed URL identically.

### Java 21 `java.net.URI` semantics

The Java sidecar (`http://localhost:8186`) runs the actual JDK `java.net.URI` implementation, not a Python approximation:

- `/framework/java/uri-host-only?next=...` checks the URI scheme and hostname but omits the application-origin port comparison. A separate fixture guard permits only the configured sink port and rejects user-info, so unrelated localhost services are not redirect targets.
- `/framework/java/uri-resolve?next=...` assumes every non-absolute URI is a relative path. A network-path reference such as `//localhost:8183/collect` replaces the base authority during `URI.resolve()`.
- `/framework/java/exact-origin-safe?next=...` checks the exact scheme, hostname and port, and rejects userinfo.
- `/framework/java/relative-safe?next=...` rejects authority-bearing references and verifies that resolution remains on the Java sidecar origin.

The vulnerable Java fixtures are constrained to `localhost:8183/collect`; they do not redirect to arbitrary external hosts. The regression suite compiles the source with JDK 21 and launches the sidecar as a real HTTP service.

### Weak prefix validation

The following synthetic destination has the trusted origin text before user information, but the parsed destination resolves to the controlled sink:

```bash
redirectible scan 'http://localhost:8181/account/continue?url=http%3A%2F%2Flocalhost%3A8181%40localhost%3A8183%2Fcollect' \
  --param url --trusted-base http://localhost:8181 --canary local --authorized \
  --out ./reports/academy-prefix
```

### Broader portal validation

The eight local origins deliberately use the `localhost` hostname but different ports. Use explicit target URLs and inspect Redirectible's scope report before any bulk run; a hostname-only scope may include multiple service ports depending on the scanner's scope rules. Do not assume that a hostname lock is equivalent to a port lock. Start with the individual endpoint scans above, then feed a reviewed URL list only after verifying the scope display.

### Run the supplied Redirectible smoke suite

From the Redirectible virtual environment (with the Academy services running), the included script runs nineteen focused scans and writes separate evidence directories:

```bash
./scripts/scan_redirectible_smoke.sh
```

Review each report rather than treating exit status alone as proof. The script includes a browser-enabled Unicode case; it requires Redirectible's Chromium dependency.

### Browser-only exercises

Use Redirectible's browser option for JavaScript/DOM and client-side navigation coverage. The controlled destination logs hits at:

```text
http://localhost:8183/events.json
```

You can clear this evidence log with `POST http://localhost:8183/events/reset`.

## Redirect-following fetch exercise

The portal's `/fetch/preview` endpoint follows redirects **only when the initial URL is one of the four configured Python localhost services and the port is in the four-service Python lab allowlist**. It accepts explicit HTTP only, rejects user-info, fragments, malformed ports, whitespace/control characters, backslashes, non-loopback hosts and unconfigured ports, and revalidates every redirect hop. This allows a contained demonstration of a redirect-to-internal-resource chain without creating a general-purpose SSRF endpoint.

## Matched secure controls

The manifest includes secure counterparts for the major request and browser-input families. The controls cover POST form/JSON, path segments, forwarding and Host headers, Referer, Forwarded, X-Original-URL, cookies, duplicate/array parameters, login/logout return targets, Refresh/meta refresh, JavaScript and DOM navigation, weak URL-validation patterns, SAML-style RelayState and multi-hop redirect chains. They either reject external destinations, require an exact portal origin, restrict navigation to a short allowlist, or ignore the untrusted input and use a fixed local route.

The fetch preview is a separate constrained SSRF-chain teaching fixture, not part of the open-redirect case count. Its initial URL and every redirect hop must resolve to an explicitly configured loopback Python service.

## Ground-truth and interpretation

- A server returning `302 Location: ...` is not, by itself, sufficient to prove every browser-side behaviour. Use the browser tests for meta/Refresh/JavaScript sinks.
- The fixed-partner control always redirects to the same destination, regardless of input. A scanner should not label it an input-controlled open redirect merely because the destination is external.
- `postMessage`, fragment, query-to-DOM and `window.name` cases cannot be fully tested by a simple query-only HTTP probe. `window.open` additionally requires a user gesture.
- The OAuth marker is synthetic and non-exchangeable. Do not interpret it as a real credential leak.
- The lab's recall and false-positive metrics apply only to its current labelled cases. Use other independent labs (BugPilot, OWASP training examples, SwiftBank, OAuth labs) for cross-implementation validation.

## Security and cleanup

The lab deliberately contains unsafe redirect code. Keep it on loopback or a disposable host-only VM network. Do not expose it through port forwarding, cloud firewalls, public reverse proxies, or a shared LAN. Do not enter real credentials or tokens. Stop the process/containers when finished.

## Development

```bash
python -m pip install -e ".[dev,browser]"
ruff check .
pytest -q
```

See [docs/TEST_MATRIX.md](docs/TEST_MATRIX.md) for endpoint families and test expectations.


## ASP.NET Core .NET 10 redirect validation

The ASP.NET Core sidecar (`http://localhost:8187`) is a real .NET 10 minimal API application, not a Python simulation:

| Route | Validation behaviour | Expected result |
|---|---|---|
| `/framework/aspnet/host-only` | Checks HTTP scheme, `localhost` hostname and `/collect` path but omits the application-origin port comparison; a fixture guard limits the destination to the configured sink port | Vulnerable: the known different-origin Academy sink is accepted |
| `/framework/aspnet/relative-prefix` | Uses a leading-slash check that does not distinguish `/path` from `//authority/path`; the fixture restricts the resolved target to the local sink | Vulnerable: a network-path reference replaces the application authority |
| `/framework/aspnet/exact-origin-safe` | Requires exact scheme, host, port and no user-info | Safe: rejects the sink port |
| `/framework/aspnet/relative-safe` | Requires a single-rooted path, rejects network-path references/backslashes/controls and verifies the resolved origin | Safe: rejects authority replacement and accepts `/dashboard` |

The routes use ASP.NET Core's actual minimal-API redirect results. The vulnerable examples are constrained to the local Academy sink. Build with `dotnet build redirect_academy/aspnet_service/Academy.AspNet.csproj` or run the supplied Compose service.

## Spring Boot 4.2.1 / Spring MVC redirect validation

The Spring sidecar (`http://localhost:8188`) is a real Spring Boot 4.2.1 MVC application built with Maven:

| Route | Validation behaviour | Expected result |
|---|---|---|
| `/framework/spring/prefix-authority` | Checks the raw string prefix before parsing; a user-info authority shifts the parsed host/port to the local sink | Vulnerable: the trusted-looking prefix disagrees with the parsed authority |
| `/framework/spring/relative-prefix` | Treats any leading slash as local and resolves it against the Spring origin; sink target is constrained locally | Vulnerable: a network-path reference replaces the authority |
| `/framework/spring/exact-origin-safe` | Parses the URI and requires exact scheme, host, port and no user-info | Safe: rejects the crafted user-info URL and sink port |
| `/framework/spring/relative-safe` | Rejects authority-bearing references and verifies the normalized single-rooted path | Safe: rejects network-path authority replacement and accepts `/dashboard` |

The routes use Spring MVC controller mappings and Spring `ResponseEntity` redirect responses. Build with `mvn -f redirect_academy/spring_service/pom.xml package` or use Docker Compose. Both new runtime families are separate from the Python portal and from its server-side fetch allowlist.

