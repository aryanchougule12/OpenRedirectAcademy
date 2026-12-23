# Redirectible validation protocol

The Academy is an external target corpus for Redirectible. Do not tune the scanner against only the Academy's manifest and then describe the resulting score as real-world accuracy. Preserve a separate result for the tool's own benchmark, every external lab, and any independent manual test.

## Test stages

1. **Service health:** verify the four Python loopback services respond on ports 8181–8184 and the Node.js, Java, ASP.NET Core and Spring Boot sidecars respond on ports 8185–8188.
2. **Ground truth:** run `pytest -q -m 'not browser'` and confirm the 113-case manifest (65 vulnerable, 48 safe), unique case IDs, family/runtime/evidence metadata, request recipes and secure-control references are consistent. The Node.js cases require Node.js 22 or newer; the Java cases require JDK 21 or newer; ASP.NET Core requires .NET 10; Spring Boot requires Maven and JDK 21.
3. **HTTP-only baseline:** scan one simple `/redirect/raw` endpoint. Confirm the `Location` header and final origin independently with `curl`.
4. **Validator bypasses:** test prefix, substring, hostname/netloc suffix, regex, decode order, control stripping, Unicode-dot, numeric-IP and Python `urllib.parse` hostname/port plus `urljoin` network-path cases; Node.js legacy `url.parse()` triple-/quad-slash differentials; Java `URI` hostname/port plus `URI.resolve()`; ASP.NET Core host-only and network-path checks; and Spring Boot raw-prefix/user-info and network-path checks individually.
5. **Input surfaces:** test query, repeated query, array query, form, JSON, path, Host, Forwarded, X-Forwarded-Host, X-Original-URL, Referer, cookie, and method-specific HEAD/PUT/PATCH/DELETE redirects. Record HEAD's empty body and distinguish 307/308 method preservation from 303 follow-up GET semantics.
6. **Browser:** test HTTP Location, Refresh, meta refresh, JavaScript sinks, query/fragment/referrer/window.name/postMessage sources, vulnerable and safe `window.open`, query-to-DOM navigation, and same-origin secure DOM counterparts. Confirm runtime parser/framework vulnerable routes reach only the local sink while their secure controls reject authority replacement. The Java, ASP.NET Core and Spring Boot cases are HTTP-observable and do not require browser testing.
7. **Application flows:** test login/logout return targets, OAuth authorization `redirect_uri`, OIDC logout `post_logout_redirect_uri`, SAML-style RelayState and multi-hop chains. The OIDC logout fixture uses a non-JWT marker and does not implement real identity/session handling.
8. **Negative controls:** test fixed internal, fixed partner, exact allowlist, strict relative path and reject-all. A fixed external destination is not automatically an open redirect: prove the destination depends on user input.
9. **Regression:** after every scanner change, run its full test suite and compare old/new results on all previous lab corpora.
10. **Independent scorecard:** export findings with stable Academy `case_id` values and `confirmed` / `candidate` classifications, then run `redirect-academy evaluate`. Keep HTTP-only and real-browser profiles separate; see [EVALUATOR.md](EVALUATOR.md).

## Evidence to save for every case

| Field | Required observation |
|---|---|
| Case ID | Ground-truth ID from `redirect-academy manifest` |
| Input | Exact request method, URL, body and relevant headers/cookies |
| Response | Status, Location/Refresh header and response body excerpt |
| Browser | Final URL/origin, navigation type and attacker-sink event (when applicable) |
| Scanner | Finding status, confidence tier, severity, parameter, injection surface and evidence path |
| Result | TP, FN, FP, or correctly rejected safe control |
| Notes | Parser/runtime, browser version, redirects followed and environmental limitations |

## Metrics

- **Recall:** confirmed true-positive vulnerable cases / all vulnerable cases that the chosen test mode can actually observe.
- **False positives:** findings on labelled safe controls. Report L0/L1 heuristic candidates separately from confirmed findings.
- **Precision:** confirmed true positives / all confirmed findings in the tested set. Also report candidate-level precision separately when available.
- **Browser coverage:** count of browser-required cases tested with an actual browser, not mocked Playwright.
- **Deduplication:** group multiple parameter/payload probes that demonstrate the same endpoint sink and root cause, but retain probe evidence under the grouped finding.

Do not count a browser-required case as a scanner false negative when the browser test was not run. Mark it `not evaluated` and keep it out of the applicable denominator.

## Initial acceptance targets

For this lab's first pass, the operational targets are:

- no findings on safe controls that are applicable to the selected scan profile; browser-required controls are assessed only in the real-browser profile;
- findings on every vulnerable case that the current scan mode can observe;
- browser-only cases reported as unconfirmed/skipped when no browser is available, never promoted as confirmed XSS/redirect proof solely from reflection;
- at least one independent reproduction for every confirmed finding;
- grouped reporting for multiple synthetic parameter names that trigger the same header sink.

These are lab targets, not a claim that a scanner can achieve perfect recall on arbitrary production applications.


### Java `java.net.URI` parser semantics

The Java sidecar is a real JDK 21 service at `http://localhost:8186`. It covers host-only validation that ignores ports and `URI.resolve()` network-path authority replacement, alongside exact-origin and relative-reference controls. Compile and run it using the commands in the README, or use the `java-parser` Compose service. Java routes are HTTP-observable and are not marked as browser-required.


### ASP.NET Core and Spring Boot framework families

The ASP.NET Core .NET 10 sidecar runs on `http://localhost:8187`; the Spring Boot 4.2.1 MVC sidecar runs on `http://localhost:8188`. Their manifests map each vulnerable route to an exact-origin or strict-relative control. Use the runtime-specific tests in `tests/test_framework_services.py` and the `aspnet-parser` / `spring-parser` Compose services. Their redirect destinations are constrained to the local sink; these are not arbitrary external redirect services.
