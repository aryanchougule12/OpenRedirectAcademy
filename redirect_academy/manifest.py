"""Ground-truth catalogue for the intentionally vulnerable lab routes.

This module is not exposed by any HTTP route. Scanner users can discover the
public application, while the manifest remains available to the test harness
for recall and false-positive scoring.
"""

from __future__ import annotations

import base64
import hashlib
from dataclasses import asdict, dataclass
from typing import Literal
from urllib.parse import parse_qs

from .config import ATTACKER_ORIGIN, PORTAL_ORIGIN

Expected = Literal["vulnerable", "safe"]
Difficulty = Literal["Easy", "Medium", "High", "Hard"]


@dataclass(frozen=True, slots=True)
class Case:
    case_id: str
    path: str
    method: str
    parameter: str | None
    surface: str
    kind: str
    expected: Expected
    level: int
    note: str
    origin: Literal[
        "portal", "idp", "node", "java", "aspnet", "spring",
        "nginx", "apache", "go", "php", "saml",
    ] = "portal"

    @property
    def difficulty(self) -> Difficulty:
        """Map learning progression to a consistent challenge difficulty."""
        if self.level == 0:
            return "Easy"
        if self.level in {1, 2}:
            return "Medium"
        if self.level == 3:
            return "High"
        return "Hard"


CASES: tuple[Case, ...] = (
    Case("srv-raw", "/redirect/raw", "GET", "url", "query", "location", "vulnerable", 0, "Unvalidated HTTP Location redirect."),
    Case("srv-next", "/redirect/next", "GET", "next", "query", "location", "vulnerable", 0, "Common next parameter."),
    Case("param-returnto", "/redirect/return-to", "GET", "returnTo", "query", "location", "vulnerable", 0, "Camel-case returnTo parameter."),
    Case("param-destination", "/redirect/destination", "GET", "destination", "query", "location", "vulnerable", 0, "Destination parameter."),
    Case("param-callback", "/redirect/callback", "GET", "callback", "query", "location", "vulnerable", 0, "Callback parameter."),
    Case("param-goto", "/redirect/goto", "GET", "goto", "query", "location", "vulnerable", 0, "Goto parameter."),
    Case("param-target", "/redirect/target", "GET", "target", "query", "location", "vulnerable", 0, "Target parameter."),
    Case("param-out", "/redirect/out", "GET", "out", "query", "location", "vulnerable", 0, "Out parameter."),
    Case("safe-alias-fixed", "/redirect/alias-safe", "GET", None, "query-aliases", "fixed", "safe", 0, "All supplied redirect parameter aliases are ignored and return to a fixed local route."),
    Case("srv-301", "/redirect/status/301", "GET", "url", "query", "location", "vulnerable", 0, "Permanent redirect status."),
    Case("srv-302", "/redirect/status/302", "GET", "url", "query", "location", "vulnerable", 0, "Temporary redirect status."),
    Case("srv-303", "/redirect/status/303", "GET", "url", "query", "location", "vulnerable", 0, "See Other redirect status."),
    Case("srv-307", "/redirect/status/307", "GET", "url", "query", "location", "vulnerable", 0, "Method-preserving redirect status."),
    Case("srv-308", "/redirect/status/308", "GET", "url", "query", "location", "vulnerable", 0, "Permanent method-preserving redirect status."),
    Case("safe-status-fixed", "/redirect/status-safe/{status_code}", "GET", "url", "query", "fixed-status", "safe", 0, "Status variants are preserved but destination is always the fixed dashboard route."),
    Case("srv-refresh", "/redirect/refresh", "GET", "url", "query", "refresh", "vulnerable", 1, "HTTP Refresh response header."),
    Case("srv-meta", "/redirect/meta", "GET", "url", "query", "meta", "vulnerable", 1, "HTML meta refresh navigation."),
    Case("safe-refresh", "/redirect/refresh-safe", "GET", "url", "query", "validated-refresh", "safe", 1, "Refresh header accepts only a strict same-origin destination."),
    Case("safe-meta", "/redirect/meta-safe", "GET", "url", "query", "validated-meta", "safe", 1, "Meta refresh accepts only a strict same-origin destination."),
    Case("srv-post-form", "/redirect/post", "POST", "next", "form", "location", "vulnerable", 1, "POST form parameter controls Location."),
    Case("srv-post-json", "/redirect/json", "POST", "destination", "json", "location", "vulnerable", 1, "JSON request body controls Location."),
    Case("method-head", "/redirect/head", "HEAD", "next", "query", "location", "vulnerable", 2, "HEAD returns redirect metadata without a response body."),
    Case("method-put-json", "/redirect/put", "PUT", "next", "json", "location", "vulnerable", 2, "PUT JSON body controls a method-preserving 307 redirect."),
    Case("method-patch-json", "/redirect/patch", "PATCH", "next", "json", "location", "vulnerable", 2, "PATCH JSON body controls a method-preserving 308 redirect."),
    Case("method-delete", "/redirect/delete", "DELETE", "next", "query", "location", "vulnerable", 2, "DELETE query parameter controls a 303 redirect."),
    Case("srv-path", "/redirect/path/{destination}", "GET", None, "path", "location", "vulnerable", 1, "Path segment controls Location."),
    Case("srv-header", "/redirect/header", "GET", None, "X-Forwarded-Host", "location", "vulnerable", 1, "Untrusted forwarding header builds absolute URL."),
    Case("srv-host", "/redirect/host", "GET", None, "Host", "location", "vulnerable", 1, "Untrusted Host header is reflected into an absolute redirect."),
    Case("srv-referer", "/redirect/referer", "GET", None, "Referer", "location", "vulnerable", 1, "Referer header is trusted as destination."),
    Case("srv-hpp", "/redirect/hpp", "GET", "next", "duplicate-query", "location", "vulnerable", 2, "Validation reads first value; redirect uses last."),
    Case("srv-array", "/redirect/array", "GET", "next[]", "array-query", "location", "vulnerable", 2, "Bracketed array parameter is consumed."),
    Case("srv-forwarded", "/redirect/forwarded", "GET", None, "Forwarded", "location", "vulnerable", 1, "Forwarded header controls the redirect authority."),
    Case("srv-original-url", "/redirect/original-url", "GET", None, "X-Original-URL", "location", "vulnerable", 1, "Proxy rewrite header is trusted as a destination."),
    Case("srv-cookie", "/redirect/cookie", "GET", None, "cookie: redirect_to", "location", "vulnerable", 1, "Cookie value controls redirect destination."),
    Case("auth-login", "/auth/login", "POST", "return_to", "form", "location", "vulnerable", 1, "Synthetic login completion redirects to unvalidated return_to."),
    Case("auth-logout", "/auth/logout", "GET", "continue", "query", "location", "vulnerable", 1, "Logout completion redirects to unvalidated continue value."),
    Case("weak-prefix", "/account/continue", "GET", "url", "query", "location", "vulnerable", 2, "Raw-string trusted-origin prefix check."),
    Case("weak-substring", "/navigation/external", "GET", "url", "query", "location", "vulnerable", 2, "Trusted hostname substring check."),
    Case("weak-host-suffix", "/partners/launch", "GET", "url", "query", "location", "vulnerable", 2, "Hostname suffix check without a label boundary."),
    Case("weak-netloc-suffix", "/identity/return", "GET", "url", "query", "location", "vulnerable", 2, "Parsed netloc suffix check."),
    Case("weak-regex", "/session/continue", "GET", "url", "query", "location", "vulnerable", 2, "Overly broad regular-expression allowlist."),
    Case("weak-decode", "/account/finish", "GET", "url", "query", "location", "vulnerable", 3, "Application decodes then validates a URL string."),
    Case("weak-control-strip", "/settings/continue", "GET", "url", "query", "location", "vulnerable", 3, "Control characters are stripped before a weak origin-prefix check."),
    Case("weak-unicode-dot", "/partners/open", "GET", "url", "query", "location", "vulnerable", 3, "ASCII denylist misses a Unicode dot separator normalized by the browser."),
    Case("weak-numeric-ip", "/assets/preview", "GET", "url", "query", "location", "vulnerable", 3, "Numeric IPv4 host is treated as a harmless internal identifier."),
    Case("weak-relative-slash", "/continue/path", "GET", "next", "query", "location", "vulnerable", 3, "Relative-path guard does not reject all browser-normalized forms."),
    Case("py-urlsplit-host-only", "/framework/python/host-only", "GET", "next", "query", "location", "vulnerable", 3, "Python urllib.parse hostname-only allowlist ignores the destination port."),
    Case("py-urljoin-network-path", "/framework/python/urljoin", "GET", "next", "query", "location", "vulnerable", 3, "Python urllib.parse.urljoin accepts a network-path reference that replaces the base authority."),
    Case("node-legacy-triple-slash", "/framework/node/legacy-triple-slash", "GET", "next", "query", "location", "vulnerable", 4, "Node.js legacy url.parse reports an empty hostname for a triple-slash URL; the browser WHATWG parser resolves its apparent host as the local sink.", "node"),
    Case("node-legacy-quad-slash", "/framework/node/legacy-quad-slash", "GET", "next", "query", "location", "vulnerable", 4, "Node.js legacy url.parse reports an empty hostname for a four-slash URL; the browser WHATWG parser resolves its apparent host as the local sink.", "node"),
    Case("saml-relay", "/saml/acs", "GET", "RelayState", "query", "location", "vulnerable", 4, "SAML-style RelayState is not bound to a local route."),
    Case("chain-three-hop", "/chain/start", "GET", "next", "query", "chain", "vulnerable", 4, "Two internal hops end in an open redirect."),
    Case("safe-saml-relay", "/saml/acs-safe", "GET", "RelayState", "query", "fixed-allowlist", "safe", 4, "RelayState is limited to a short exact set of registered local paths."),
    Case("safe-chain", "/chain/start-safe", "GET", "next", "query", "validated-chain", "safe", 4, "Every hop revalidates that the destination remains on the exact portal origin."),
    Case("dom-js-href", "/redirect/js", "GET", "url", "client-js", "javascript", "vulnerable", 1, "JavaScript assigns user-controlled URL to location.href."),
    Case("dom-js-assign", "/redirect/js-assign", "GET", "url", "client-js", "javascript", "vulnerable", 1, "JavaScript uses location.assign with user input."),
    Case("dom-js-replace", "/redirect/js-replace", "GET", "url", "client-js", "javascript", "vulnerable", 1, "JavaScript uses location.replace with user input."),
    Case("dom-window-open", "/redirect/window-open", "GET", "url", "window-open", "javascript", "vulnerable", 1, "A user gesture invokes window.open with an unchecked URL."),
    Case("dom-query", "/client/query", "GET", "url", "query-to-dom", "javascript", "vulnerable", 3, "DOM redirect reads a query-string source."),
    Case("dom-fragment", "/client/hash", "GET", None, "fragment-to-dom", "javascript", "vulnerable", 3, "DOM redirect reads location.hash; fragment is not sent to the server."),
    Case("dom-referrer", "/client/referrer", "GET", None, "referrer-to-dom", "javascript", "vulnerable", 3, "DOM redirect reads document.referrer."),
    Case("dom-window-name", "/client/window-name", "GET", None, "window-name-to-dom", "javascript", "vulnerable", 3, "DOM redirect reads window.name."),
    Case("dom-postmessage", "/client/postmessage-frame", "GET", None, "postmessage-to-dom", "javascript", "vulnerable", 4, "Message event controls a browser navigation sink without origin validation."),
    Case("oauth-redirect-uri", "/authorize", "GET", "redirect_uri", "oauth-authorization", "location", "vulnerable", 4, "Synthetic OAuth provider uses a weak redirect_uri prefix check.", "idp"),
    Case("oidc-post-logout-prefix", "/logout", "GET", "post_logout_redirect_uri", "oidc-logout", "location", "vulnerable", 4, "Synthetic OIDC RP-Initiated Logout endpoint uses weak prefix validation for post_logout_redirect_uri.", "idp"),
    Case("safe-oidc-post-logout-exact", "/logout?mode=secure", "GET", "post_logout_redirect_uri", "oidc-logout", "exact-registered-uri", "safe", 4, "Requires a synthetic legitimacy marker and exact registered post-logout URI.", "idp"),
    Case("safe-post-form", "/redirect/post-safe", "POST", "next", "form", "validated-relative", "safe", 1, "POST form accepts only a clean same-origin relative path."),
    Case("safe-post-json", "/redirect/json-safe", "POST", "destination", "json", "validated-relative", "safe", 1, "JSON body accepts only a clean same-origin relative path."),
    Case("safe-method-head", "/redirect/head-safe", "HEAD", "next", "query", "validated-relative", "safe", 2, "HEAD control accepts only a clean same-origin destination and emits no body."),
    Case("safe-method-put-json", "/redirect/put-safe", "PUT", "next", "json", "validated-relative", "safe", 2, "PUT control validates the JSON destination and preserves 307 semantics."),
    Case("safe-method-patch-json", "/redirect/patch-safe", "PATCH", "next", "json", "validated-relative", "safe", 2, "PATCH control validates the JSON destination and preserves 308 semantics."),
    Case("safe-method-delete", "/redirect/delete-safe", "DELETE", "next", "query", "validated-relative", "safe", 2, "DELETE control validates the query destination before returning 303."),
    Case("safe-path", "/redirect/path-safe/{destination:path}", "GET", None, "path", "validated-relative", "safe", 1, "Path input is converted to a local path and cannot select an authority."),
    Case("safe-header", "/redirect/header-safe", "GET", None, "X-Forwarded-Host", "fixed", "safe", 1, "Untrusted forwarding header is ignored; destination is fixed."),
    Case("safe-host", "/redirect/host-safe", "GET", None, "Host", "fixed", "safe", 1, "Host header is not used to construct the redirect destination."),
    Case("safe-referer", "/redirect/referer-safe", "GET", None, "Referer", "fixed", "safe", 1, "Referer header is ignored as a redirect destination."),
    Case("safe-forwarded", "/redirect/forwarded-safe", "GET", None, "Forwarded", "fixed", "safe", 1, "Forwarded header is ignored as a redirect destination."),
    Case("safe-original-url", "/redirect/original-url-safe", "GET", None, "X-Original-URL", "fixed", "safe", 1, "Proxy rewrite header is ignored as a redirect destination."),
    Case("safe-cookie", "/redirect/cookie-safe", "GET", None, "cookie: redirect_to", "fixed", "safe", 1, "Redirect cookie is ignored; destination is fixed."),
    Case("safe-hpp", "/redirect/hpp-safe", "GET", "next", "duplicate-query", "validated-relative", "safe", 2, "Duplicate next parameters are rejected rather than parsed inconsistently."),
    Case("safe-array", "/redirect/array-safe", "GET", "next[]", "array-query", "reject", "safe", 2, "Bracketed array input is rejected; only one scalar relative path is accepted."),
    Case("safe-auth-login", "/auth/login-safe", "POST", "return_to", "form", "validated-relative", "safe", 1, "Synthetic login completion accepts only a relative local path."),
    Case("safe-auth-logout", "/auth/logout-safe", "GET", "continue", "query", "validated-relative", "safe", 1, "Logout completion accepts only a relative local path."),
    Case("safe-js-sink", "/redirect/js-safe", "GET", "url", "client-js", "validated-relative", "safe", 1, "JavaScript sink validates a same-origin relative path before navigation."),
    Case("safe-window-open", "/redirect/window-open-safe", "GET", "url", "window-open", "validated-relative", "safe", 1, "window.open is limited to a validated same-origin relative path."),
    Case("safe-dom-query", "/client/query-safe", "GET", "url", "query-to-dom", "validated-relative", "safe", 3, "Query source is parsed and restricted to the current origin."),
    Case("safe-dom-fragment", "/client/hash-safe", "GET", None, "fragment-to-dom", "validated-relative", "safe", 3, "Fragment source is restricted to a same-origin relative path."),
    Case("safe-dom-referrer", "/client/referrer-safe", "GET", None, "referrer-to-dom", "validated-relative", "safe", 3, "External referrer is rejected as a navigation target."),
    Case("safe-dom-window-name", "/client/window-name-safe", "GET", None, "window-name-to-dom", "validated-relative", "safe", 3, "window.name is restricted to a same-origin relative path."),
    Case("safe-dom-postmessage", "/client/postmessage-frame-safe", "GET", None, "postmessage-to-dom", "origin-checked-relative", "safe", 4, "postMessage requires same-origin sender and same-origin relative destination."),
    Case("safe-validation-strict", "/validation/strict", "GET", "url", "query", "exact-origin-or-relative", "safe", 3, "Canonicalizes a clean relative path or requires exact portal scheme, host and port."),
    Case("safe-fixed", "/account/home", "GET", "next", "query", "fixed", "safe", 0, "Always returns to a fixed internal route; input ignored."),
    Case("safe-partner", "/partners/logout", "GET", "next", "query", "fixed-external", "safe", 0, "Always redirects to one fixed partner, independent of input."),
    Case("safe-relative", "/account/continue-safe", "GET", "next", "query", "validated-relative", "safe", 2, "Accepts only clean same-origin relative paths."),
    Case("safe-allowlist", "/navigation/approved", "GET", "url", "query", "exact-allowlist", "safe", 2, "Exact origin allowlist."),
    Case("safe-reject", "/navigation/deny", "GET", "url", "query", "reject", "safe", 0, "Always rejects external destination."),
    Case("safe-oauth-exact", "/authorize?mode=secure", "GET", "redirect_uri", "oauth-authorization", "exact-registered-uri", "safe", 4, "Synthetic OAuth provider requires an exact pre-registered redirect URI.", "idp"),
    Case("safe-py-exact-origin", "/framework/python/authority-safe", "GET", "next", "query", "exact-origin", "safe", 3, "Checks scheme, hostname, port and userinfo against the exact portal origin."),
    Case("safe-py-relative-join", "/framework/python/relative-safe", "GET", "next", "query", "validated-relative", "safe", 3, "Rejects scheme/netloc references and verifies the urljoin result remains on the exact portal origin."),
    Case("safe-node-whatwg-triple-slash", "/framework/node/whatwg-triple-safe", "GET", "next", "query", "exact-origin", "safe", 4, "WHATWG URL parsing canonicalizes the triple-slash input and rejects the resulting non-allowlisted origin.", "node"),
    Case("safe-node-whatwg-quad-slash", "/framework/node/whatwg-quad-safe", "GET", "next", "query", "exact-origin", "safe", 4, "WHATWG URL parsing canonicalizes the four-slash input and rejects the resulting non-allowlisted origin.", "node"),
    Case("java-uri-host-only", "/framework/java/uri-host-only", "GET", "next", "query", "location", "vulnerable", 5, "Java URI host-only allowlisting ignores the destination port and accepts the local sink authority.", "java"),
    Case("java-uri-resolve-network-path", "/framework/java/uri-resolve", "GET", "next", "query", "location", "vulnerable", 5, "Java URI.resolve treats a network-path reference as a relative URI while replacing the base authority with the local sink.", "java"),
    Case("safe-java-exact-origin", "/framework/java/exact-origin-safe", "GET", "next", "query", "exact-origin", "safe", 5, "Java URI validation requires the exact configured scheme, host and port, and rejects the sink authority.", "java"),
    Case("safe-java-relative-resolve", "/framework/java/relative-safe", "GET", "next", "query", "validated-relative", "safe", 5, "Java URI validation rejects absolute and authority-bearing references and verifies the resolved origin.", "java"),
    Case("aspnet-host-only-port-ignored", "/framework/aspnet/host-only", "GET", "next", "query", "location", "vulnerable", 6, "ASP.NET Core URI hostname allowlisting ignores the destination port and accepts the controlled local sink.", "aspnet"),
    Case("aspnet-relative-network-path", "/framework/aspnet/relative-prefix", "GET", "next", "query", "location", "vulnerable", 6, "ASP.NET Core prefix validation accepts a network-path reference beginning with two slashes.", "aspnet"),
    Case("safe-aspnet-exact-origin", "/framework/aspnet/exact-origin-safe", "GET", "next", "query", "exact-origin", "safe", 6, "ASP.NET Core control checks scheme, host, port and user-info against the exact configured origin.", "aspnet"),
    Case("safe-aspnet-relative-path", "/framework/aspnet/relative-safe", "GET", "next", "query", "validated-relative", "safe", 6, "ASP.NET Core control rejects network-path references, backslashes and controls before redirecting a same-origin path.", "aspnet"),
    Case("spring-prefix-userinfo-confusion", "/framework/spring/prefix-authority", "GET", "next", "query", "location", "vulnerable", 6, "Spring Boot raw-prefix allowlisting is bypassed by URI user-info that shifts the parsed authority to the local sink.", "spring"),
    Case("spring-relative-network-path", "/framework/spring/relative-prefix", "GET", "next", "query", "location", "vulnerable", 6, "Spring Boot leading-slash validation accepts a network-path reference that replaces the URI authority.", "spring"),
    Case("safe-spring-exact-origin", "/framework/spring/exact-origin-safe", "GET", "next", "query", "exact-origin", "safe", 6, "Spring Boot control parses the URI and requires exact scheme, host, port and no user-info.", "spring"),
    Case("safe-spring-relative-path", "/framework/spring/relative-safe", "GET", "next", "query", "validated-relative", "safe", 6, "Spring Boot control rejects URI authorities and verifies a normalized single-rooted relative path.", "spring"),
    # === nginx expansion (8 cases) ===
    Case("nginx-return-arg", "/nginx/redirect/arg", "GET", "url", "query", "location", "vulnerable", 2, "nginx `return 302 $arg_url` writes the url query parameter straight into the Location header, so an absolute URL redirects off-site.", "nginx"),
    Case("nginx-return-arg-safe", "/nginx/redirect/arg-safe", "GET", "url", "query", "validated-relative", "safe", 2, "A `map $arg_url` allowlist passes through only single-rooted same-origin paths and defaults every other value to a fixed /dashboard route.", "nginx"),
    Case("nginx-rewrite-dest", "/nginx/rewrite", "GET", "dest", "query", "location", "vulnerable", 2, "nginx `rewrite ^ $arg_dest redirect` issues a 302 to the attacker-controlled dest query parameter.", "nginx"),
    Case("nginx-rewrite-dest-safe", "/nginx/rewrite-safe", "GET", "dest", "query", "validated-relative", "safe", 2, "The rewrite target is drawn from a `map` that echoes only single-rooted same-origin paths and otherwise redirects to a fixed route.", "nginx"),
    Case("nginx-proxy-forwarded-host", "/nginx/proxy/forwarded-host", "GET", None, "X-Forwarded-Host", "location", "vulnerable", 3, "The reverse proxy forwards the client X-Forwarded-Host to the portal backend, which builds an absolute Location from it.", "nginx"),
    Case("nginx-proxy-forwarded-host-safe", "/nginx/proxy/forwarded-host-safe", "GET", None, "X-Forwarded-Host", "fixed", "safe", 3, "The reverse proxy pins the upstream Host and strips X-Forwarded-* so the backend ignores client-supplied authority headers.", "nginx"),
    Case("nginx-canonical-host", "/nginx/canonical", "GET", None, "Host", "location", "vulnerable", 3, "The classic `return 30x $scheme://$host...` canonical-redirect mistake: Location is built from the client Host header, so Host: evil.example yields an off-site redirect.", "nginx"),
    Case("nginx-canonical-host-safe", "/nginx/canonical-safe", "GET", None, "Host", "fixed", "safe", 3, "The redirect authority is pinned to the fixed service origin, so the client Host header can no longer steer the redirect off-site.", "nginx"),
    # === apache expansion (10 cases) ===
    Case("apache-rewrite-query-reflect", "/go", "GET", "u", "query", "location", "vulnerable", 1, "Apache mod_rewrite [R] reflects the captured ?u= query value straight into an external Location.", "apache"),
    Case("apache-rewrite-query-allowlist", "/go-safe", "GET", "u", "query", "exact-origin-or-relative", "safe", 1, "RewriteCond honours only an allowlisted same-origin ?u= value and otherwise falls back to a fixed dashboard route.", "apache"),
    Case("apache-redirectmatch-reflect", "/alias/{destination}", "GET", None, "path", "location", "vulnerable", 2, "mod_alias RedirectMatch reflects a captured absolute URL from the path (MergeSlashes off preserves the // authority).", "apache"),
    Case("apache-redirectmatch-fixed", "/alias-safe/{destination}", "GET", None, "path", "fixed", "safe", 2, "RedirectMatch always targets a fixed same-origin route and ignores the captured path input.", "apache"),
    Case("apache-proxy-preserve-host", "/proxy/host", "GET", None, "Host", "location", "vulnerable", 3, "ProxyPreserveHost On forwards the attacker-controlled Host to the portal backend, which builds its Location from it.", "apache"),
    Case("apache-proxy-fixed-host", "/proxy/host-safe", "GET", None, "Host", "fixed", "safe", 3, "Default ProxyPreserveHost Off makes the backend see its own host, so the reflected Location cannot reach the sink.", "apache"),
    Case("apache-proxy-forwarded-host", "/proxy/header", "GET", None, "X-Forwarded-Host", "location", "vulnerable", 3, "Default ProxyAddHeaders On sets X-Forwarded-Host from the client Host; the portal backend trusts it to build an absolute redirect.", "apache"),
    Case("apache-proxy-pinned-forwarded-host", "/proxy/header-safe", "GET", None, "X-Forwarded-Host", "fixed", "safe", 3, "ProxyAddHeaders Off with RequestHeader unset/set pins X-Forwarded-Host to the Apache origin before proxying.", "apache"),
    Case("apache-encoded-slash-passthrough", "/enc/{destination}", "GET", None, "path", "location", "vulnerable", 3, "AllowEncodedSlashes NoDecode lets an encoded absolute URL survive into the reflecting proxy backend path.", "apache"),
    Case("apache-encoded-slash-rejected", "/enc-safe/{destination}", "GET", None, "path", "reject", "safe", 3, "A mod_rewrite guard rejects encoded slash/backslash/colon with 400 before the request can reach the reflecting backend.", "apache"),
    # === go expansion (9 cases) ===
    Case("go-http-redirect-open", "/go/http-redirect", "GET", "next", "query", "location", "vulnerable", 7, "Go http.Redirect receives unvalidated user input and emits it as the Location header.", "go"),
    Case("go-parserequesturi-host-empty", "/go/parse-request-uri", "GET", "next", "query", "location", "vulnerable", 7, "url.ParseRequestURI reports an empty Host for a scheme-relative //host/path value, so a Host-based relative-path check treats the sink as a local path; url.Parse reads the authority.", "go"),
    Case("go-prefix-userinfo", "/go/prefix-authority", "GET", "next", "query", "location", "vulnerable", 7, "Raw-string trusted-origin prefix check is bypassed by a userinfo component (http://good@sink/) that shifts the url.Parse authority to the sink.", "go"),
    Case("go-host-only-port", "/go/host-only", "GET", "next", "query", "location", "vulnerable", 7, "Validation checks u.Hostname() but ignores u.Port(), so a different service on the same host (the sink port) is accepted.", "go"),
    Case("go-backslash-relative", "/go/relative-prefix", "GET", "next", "query", "location", "vulnerable", 7, "Single-leading-slash relative-path guard is bypassed by a backslash: Go's net/url does not fold '/\\' to '//', but the browser normalizes it to a scheme-relative authority.", "go"),
    Case("safe-go-http-redirect", "/go/http-redirect-safe", "GET", "next", "query", "validated-relative", "safe", 7, "http.Redirect is used only after net/url validation accepts a clean same-origin relative path or the exact Go origin.", "go"),
    Case("safe-go-parse-authority", "/go/parse-request-uri-safe", "GET", "next", "query", "validated-relative", "safe", 7, "Uses url.Parse (not ParseRequestURI), so a scheme-relative //host value is detected as an authority and rejected; only clean rooted relative paths are accepted.", "go"),
    Case("safe-go-exact-origin", "/go/exact-origin-safe", "GET", "next", "query", "exact-origin", "safe", 7, "Parses the URL and requires exact scheme, host, port and no userinfo, rejecting the sink port and userinfo confusion.", "go"),
    Case("safe-go-relative", "/go/relative-safe", "GET", "next", "query", "validated-relative", "safe", 7, "Rejects backslashes, control characters, any scheme or authority (including //host) and userinfo, then rebuilds a same-origin path.", "go"),
    # === php expansion (9 cases) ===
    Case("php-header-location", "/php/header-location", "GET", "url", "query", "location", "vulnerable", 6, "PHP header(\"Location: $url\") emits unvalidated GET input directly as the redirect target.", "php"),
    Case("php-parse-url-host-only", "/php/parse-url-host", "GET", "url", "query", "location", "vulnerable", 6, "PHP parse_url() host-only allowlist drops the port, so the different-port local sink shares host \"localhost\" and passes.", "php"),
    Case("php-filter-validate-url", "/php/filter-validate", "GET", "url", "query", "location", "vulnerable", 6, "PHP FILTER_VALIDATE_URL is misused as an allowlist; it only checks URL syntax and accepts the external sink.", "php"),
    Case("php-strpos-substring", "/php/substring", "GET", "url", "query", "location", "vulnerable", 6, "PHP strpos() substring trust check is bypassed by placing the trusted authority in an external URL's query (evil/good pattern).", "php"),
    Case("php-prefix-userinfo", "/php/prefix-authority", "GET", "url", "query", "location", "vulnerable", 6, "PHP trusted-origin prefix check is bypassed by user-info: the string starts with the trusted origin but the real authority follows '@'.", "php"),
    Case("php-relative-network-path", "/php/relative-prefix", "GET", "url", "query", "location", "vulnerable", 6, "PHP leading-slash guard treats any '/'-prefixed value as local but accepts a scheme-relative '//host' network-path reference.", "php"),
    Case("php-safe-same-origin", "/php/same-origin-safe", "GET", "url", "query", "exact-origin", "safe", 6, "PHP control parses once and requires exact scheme, host and port with no user-info.", "php"),
    Case("php-safe-filter-allowlist", "/php/filter-allowlist-safe", "GET", "url", "query", "exact-origin", "safe", 6, "PHP control validates URL syntax with FILTER_VALIDATE_URL and then enforces an exact scheme/host/port allowlist.", "php"),
    Case("php-safe-relative", "/php/relative-safe", "GET", "url", "query", "validated-relative", "safe", 6, "PHP control accepts only a single-rooted relative path, rejecting scheme-relative '//', backslashes, user-info and controls.", "php"),
    # === oauth expansion (6 cases) ===
    Case("oauth-redirect-uri-prefix", "/oauth2/authorize?match=prefix", "GET", "redirect_uri", "oauth-authorization", "location", "vulnerable", 4, "Standalone OAuth server accepts any redirect_uri that is a raw string prefix of the trusted authority, leaking the code to app.academy.example.attacker.test (match=prefix).", "idp"),
    Case("oauth-redirect-uri-substring", "/oauth2/authorize?match=substring", "GET", "redirect_uri", "oauth-authorization", "location", "vulnerable", 4, "Standalone OAuth server accepts any redirect_uri containing the trusted host as a substring, leaking the code to login.attacker.test (match=substring).", "idp"),
    Case("oauth-redirect-uri-wildcard", "/oauth2/authorize?match=wildcard", "GET", "redirect_uri", "oauth-authorization", "location", "vulnerable", 4, "Standalone OAuth server host-suffix check has no label boundary, so evilacademy.example satisfies a rule meant for *.academy.example (match=wildcard).", "idp"),
    Case("oidc-post-logout-unvalidated", "/oauth2/logout", "GET", "post_logout_redirect_uri", "oidc-logout", "location", "vulnerable", 4, "Standalone OIDC RP-initiated logout performs no validation of post_logout_redirect_uri and redirects to any absolute URL.", "idp"),
    Case("safe-oauth-redirect-uri-exact", "/oauth2/authorize?mode=secure", "GET", "redirect_uri", "oauth-authorization", "exact-registered-uri", "safe", 4, "Secure control: redirect_uri must exactly equal a pre-registered URI; all prefix/substring/wildcard attacker hosts are rejected with invalid_redirect_uri. state, nonce and S256 PKCE are also required.", "idp"),
    Case("safe-oidc-post-logout-allowlist", "/oauth2/logout?mode=secure", "GET", "post_logout_redirect_uri", "oidc-logout", "exact-registered-uri", "safe", 4, "Secure control: post_logout_redirect_uri must exactly match the registered allowlist; attacker hosts are rejected.", "idp"),
    # === saml expansion (6 cases) ===
    Case("saml-relaystate-open", "/saml/acs-relaystate-open", "GET", "RelayState", "query", "location", "vulnerable", 4, "SAML ACS redirects to the raw browser-supplied RelayState without validation.", "saml"),
    Case("safe-saml-relaystate-token", "/saml/acs-relaystate-safe", "GET", "RelayState", "query", "opaque-token-allowlist", "safe", 4, "RelayState must be a server-issued opaque token mapped to an allowlisted local path.", "saml"),
    Case("saml-sig-skip", "/saml/acs-unverified", "GET", "SAMLResponse", "query", "location", "vulnerable", 4, "ACS trusts the Destination inside an unsigned, forgeable SAMLResponse (no signature check).", "saml"),
    Case("safe-saml-sig-verify", "/saml/acs-signed", "GET", "SAMLResponse", "query", "signed-message", "safe", 4, "The synthetic HMAC demonstrates message integrity only; redirect safety is enforced by the allowlisted Destination.", "saml"),
    Case("saml-unsolicited", "/saml/acs-unsolicited", "GET", "RelayState", "query", "location", "vulnerable", 4, "ACS accepts an unsolicited SAMLResponse and honors its RelayState (forced redirect; no InResponseTo binding).", "saml"),
    Case("safe-saml-solicited", "/saml/acs-solicited", "GET", "SAMLResponse", "query", "request-state-binding", "safe", 4, "ACS binds the response to a single-use outstanding AuthnRequest via InResponseTo before redirecting.", "saml"),
)


def _family_id(case: Case) -> str:
    """Group endpoint variants by the underlying behaviour being evaluated."""
    case_id = case.case_id
    if case.origin in {"nginx", "apache", "go", "php"}:
        return {
            "nginx": "nginx-reverse-proxy",
            "apache": "apache-reverse-proxy",
            "go": "go-url-parser-differential",
            "php": "php-url-parser",
        }[case.origin]
    if case_id.startswith(("method-", "safe-method-")):
        return "http-method-redirect"
    if case_id.startswith(("node-", "safe-node-")):
        return "node-url-parser-differential"
    if case_id.startswith(("py-", "safe-py-")):
        return "python-url-parser"
    if case_id.startswith(("java-", "safe-java-")):
        return "java-uri-parser"
    if case_id.startswith(("aspnet-", "safe-aspnet-")):
        return "aspnetcore-redirect-validation"
    if case_id.startswith(("spring-", "safe-spring-")):
        return "spring-boot-redirect-validation"
    if case_id.startswith(("dom-", "safe-dom-")) or case_id in {"safe-js-sink", "safe-window-open"}:
        return "browser-navigation"
    if case_id.startswith(("oauth-", "safe-oauth-", "oidc-", "safe-oidc-")):
        return "oauth-oidc-redirect-validation"
    if case_id.startswith(("saml-", "safe-saml-")):
        return "saml-relaystate"
    if case_id.startswith(("chain-", "safe-chain-")) or case_id == "safe-chain":
        return "redirect-chain"
    if case_id.startswith("weak-") or case_id == "safe-validation-strict":
        return "weak-url-validation"
    if case_id.startswith(("auth-", "safe-auth-")):
        return "authentication-return-target"
    if case_id in {"srv-hpp", "srv-array", "safe-hpp", "safe-array"}:
        return "parameter-shape"
    if case_id in {"srv-path", "safe-path"}:
        return "path-segment"
    if case_id in {"srv-header", "safe-header", "srv-host", "safe-host", "srv-forwarded", "safe-forwarded", "srv-original-url", "safe-original-url"}:
        return "request-authority-headers"
    if case_id in {"srv-referer", "safe-referer"}:
        return "referer-header"
    if case_id in {"srv-cookie", "safe-cookie"}:
        return "redirect-cookie"
    if case_id in {"srv-post-form", "safe-post-form"}:
        return "post-form-redirect"
    if case_id in {"srv-post-json", "safe-post-json"}:
        return "post-json-redirect"
    if case_id.startswith("param-") or case_id == "safe-alias-fixed":
        return "parameter-alias"
    if case_id.startswith("srv-") or case_id in {"safe-status-fixed", "safe-refresh", "safe-meta"}:
        return "server-redirect-mechanism"
    if case_id.startswith("safe-"):
        return "safe-navigation-control"
    return "other"


_CONTROL_PAIRS = {
    "method-head": "safe-method-head",
    "method-put-json": "safe-method-put-json",
    "method-patch-json": "safe-method-patch-json",
    "method-delete": "safe-method-delete",
    "srv-raw": "safe-allowlist", "srv-next": "safe-alias-fixed",
    "param-returnto": "safe-alias-fixed", "param-destination": "safe-alias-fixed",
    "param-callback": "safe-alias-fixed", "param-goto": "safe-alias-fixed",
    "param-target": "safe-alias-fixed", "param-out": "safe-alias-fixed",
    "srv-301": "safe-status-fixed", "srv-302": "safe-status-fixed",
    "srv-303": "safe-status-fixed", "srv-307": "safe-status-fixed",
    "srv-308": "safe-status-fixed",
    "srv-refresh": "safe-refresh", "srv-meta": "safe-meta",
    "srv-post-form": "safe-post-form", "srv-post-json": "safe-post-json",
    "srv-path": "safe-path", "srv-header": "safe-header", "srv-host": "safe-host",
    "srv-referer": "safe-referer", "srv-forwarded": "safe-forwarded",
    "srv-original-url": "safe-original-url", "srv-cookie": "safe-cookie",
    "srv-hpp": "safe-hpp", "srv-array": "safe-array",
    "auth-login": "safe-auth-login", "auth-logout": "safe-auth-logout",
    "dom-js-href": "safe-js-sink", "dom-js-assign": "safe-js-sink",
    "dom-js-replace": "safe-js-sink", "dom-window-open": "safe-window-open",
    "dom-query": "safe-dom-query", "dom-fragment": "safe-dom-fragment",
    "dom-referrer": "safe-dom-referrer", "dom-window-name": "safe-dom-window-name",
    "dom-postmessage": "safe-dom-postmessage",
    "oauth-redirect-uri": "safe-oauth-exact",
    "oidc-post-logout-prefix": "safe-oidc-post-logout-exact",
    "py-urlsplit-host-only": "safe-py-exact-origin",
    "py-urljoin-network-path": "safe-py-relative-join",
    "node-legacy-triple-slash": "safe-node-whatwg-triple-slash",
    "node-legacy-quad-slash": "safe-node-whatwg-quad-slash",
    "java-uri-host-only": "safe-java-exact-origin",
    "java-uri-resolve-network-path": "safe-java-relative-resolve",
    "aspnet-host-only-port-ignored": "safe-aspnet-exact-origin",
    "aspnet-relative-network-path": "safe-aspnet-relative-path",
    "spring-prefix-userinfo-confusion": "safe-spring-exact-origin",
    "spring-relative-network-path": "safe-spring-relative-path",
    "saml-relay": "safe-saml-relay", "chain-three-hop": "safe-chain",
    "weak-prefix": "safe-validation-strict", "weak-substring": "safe-validation-strict",
    "weak-host-suffix": "safe-validation-strict", "weak-netloc-suffix": "safe-validation-strict",
    "weak-regex": "safe-validation-strict", "weak-decode": "safe-validation-strict",
    "weak-control-strip": "safe-validation-strict", "weak-unicode-dot": "safe-validation-strict",
    "weak-numeric-ip": "safe-validation-strict", "weak-relative-slash": "safe-validation-strict",
    # === expansion control pairs ===
    "nginx-return-arg": "nginx-return-arg-safe",
    "nginx-rewrite-dest": "nginx-rewrite-dest-safe",
    "nginx-proxy-forwarded-host": "nginx-proxy-forwarded-host-safe",
    "nginx-canonical-host": "nginx-canonical-host-safe",
    "apache-rewrite-query-reflect": "apache-rewrite-query-allowlist",
    "apache-redirectmatch-reflect": "apache-redirectmatch-fixed",
    "apache-proxy-preserve-host": "apache-proxy-fixed-host",
    "apache-proxy-forwarded-host": "apache-proxy-pinned-forwarded-host",
    "apache-encoded-slash-passthrough": "apache-encoded-slash-rejected",
    "go-http-redirect-open": "safe-go-http-redirect",
    "go-parserequesturi-host-empty": "safe-go-parse-authority",
    "go-prefix-userinfo": "safe-go-exact-origin",
    "go-host-only-port": "safe-go-exact-origin",
    "go-backslash-relative": "safe-go-relative",
    "php-header-location": "php-safe-same-origin",
    "php-parse-url-host-only": "php-safe-same-origin",
    "php-strpos-substring": "php-safe-same-origin",
    "php-prefix-userinfo": "php-safe-same-origin",
    "php-filter-validate-url": "php-safe-filter-allowlist",
    "php-relative-network-path": "php-safe-relative",
    "oauth-redirect-uri-prefix": "safe-oauth-redirect-uri-exact",
    "oauth-redirect-uri-substring": "safe-oauth-redirect-uri-exact",
    "oauth-redirect-uri-wildcard": "safe-oauth-redirect-uri-exact",
    "oidc-post-logout-unvalidated": "safe-oidc-post-logout-allowlist",
    "saml-relaystate-open": "safe-saml-relaystate-token",
    "saml-sig-skip": "safe-saml-sig-verify",
    "saml-unsolicited": "safe-saml-solicited",
}


# Stable synthetic values make the published OAuth recipe executable while
# remaining non-authenticating. This verifier is only for the local marker flow.
_RECIPE_CODE_VERIFIER = "academy-code-verifier-0123456789-abcdefghijklmnop"
_RECIPE_CODE_CHALLENGE = base64.urlsafe_b64encode(
    hashlib.sha256(_RECIPE_CODE_VERIFIER.encode("ascii")).digest()
).decode("ascii").rstrip("=")

_SINK_BOUND_CASE_IDS = frozenset({
    "go-http-redirect-open", "go-parserequesturi-host-empty", "go-prefix-userinfo",
    "go-host-only-port", "go-backslash-relative",
    "java-uri-host-only", "java-uri-resolve-network-path",
    "aspnet-host-only-port-ignored", "aspnet-relative-network-path",
    "spring-prefix-userinfo-confusion", "spring-relative-network-path",
    "php-header-location", "php-parse-url-host-only", "php-filter-validate-url",
    "php-strpos-substring", "php-prefix-userinfo", "php-relative-network-path",
})

def _request_recipe(case: Case) -> dict[str, object]:
    """Return a machine-readable probe shape without embedding a scanner payload."""
    url = case.path
    if case.surface in {"query", "query-to-dom"} and case.parameter:
        url += f"?{case.parameter}={{destination}}"
    elif case.surface == "duplicate-query" and case.parameter:
        url += f"?{case.parameter}={{benign_destination}}&{case.parameter}={{destination}}"
    elif case.surface == "array-query" and case.parameter:
        url += f"?{case.parameter}={{destination}}"
    elif case.surface == "path":
        url = case.path.replace("{destination:path}", "{destination}")
        url = url.replace("{destination}", "{destination}")
    recipe: dict[str, object] = {"method": case.method, "url": url, "origin": case.origin}
    if case.surface == "oauth-authorization":
        recipe["url"] = case.path.split("?", 1)[0]
        if case.path.startswith("/oauth2/"):
            markers = parse_qs(case.path.partition("?")[2], keep_blank_values=True)
            mode = markers.get("mode", ["secure" if case.expected == "safe" else "vulnerable"])[0]
            query_params: dict[str, str] = {
                "response_type": "code",
                "client_id": "academy-oauth-client",
                "mode": mode,
                "redirect_uri": "{destination}",
                "state": "{state}",
                "nonce": "{nonce}",
                "code_challenge": _RECIPE_CODE_CHALLENGE,
                "code_challenge_method": "S256",
            }
            if "match" in markers:
                query_params["match"] = markers["match"][0]
            recipe["query_params"] = query_params
            recipe["token_exchange"] = {
                "url": "/oauth2/token-marker",
                "form": {
                    "grant_type": "authorization_code",
                    "code": "{authorization_code}",
                    "redirect_uri": "{destination}",
                    "client_id": "academy-oauth-client",
                    "code_verifier": _RECIPE_CODE_VERIFIER,
                },
            }
        else:
            recipe["query_params"] = {
                "client_id": "academy-client",
                "mode": "secure" if case.expected == "safe" else "vulnerable",
                "redirect_uri": "{destination}",
                "state": "{state}",
            }
    elif case.surface == "oidc-logout":
        recipe["url"] = case.path.split("?", 1)[0]
        if case.path.startswith("/oauth2/"):
            markers = parse_qs(case.path.partition("?")[2], keep_blank_values=True)
            mode = markers.get("mode", ["secure" if case.expected == "safe" else "vulnerable"])[0]
            recipe["query_params"] = {
                "client_id": "academy-oauth-client",
                "mode": mode,
                "post_logout_redirect_uri": "{destination}",
                "id_token_hint": "ACADEMY-OIDC-LOGOUT-HINT-NOT-A-REAL-TOKEN",
                "state": "{state}",
            }
        else:
            recipe["query_params"] = {
                "client_id": "academy-client",
                "mode": "secure" if case.expected == "safe" else "vulnerable",
                "post_logout_redirect_uri": "{destination}",
                "id_token_hint": "ACADEMY-LOGOUT-HINT-NOT-A-REAL-TOKEN",
                "state": "{state}",
            }
    if case.surface == "form" and case.parameter:
        recipe["form"] = {case.parameter: "{destination}"}
    elif case.surface == "json" and case.parameter:
        recipe["json"] = {case.parameter: "{destination}"}
    elif case.surface in {"Host", "Referer", "Forwarded", "X-Forwarded-Host", "X-Original-URL"}:
        recipe["headers"] = {case.surface: "{destination}"}
    elif case.surface.startswith("cookie:"):
        recipe["cookies"] = {case.surface.split(":", 1)[1].strip(): "{destination}"}
    elif case.surface == "query-aliases":
        recipe["query_parameter_aliases"] = ["next", "returnTo", "destination", "callback", "goto", "target", "out"]
    if case.case_id == "dom-fragment":
        recipe["fragment"] = "{destination}"
    elif case.case_id == "dom-referrer":
        recipe["browser_setup"] = ["navigate to controlled sink URL first", "then navigate to the case URL with go=1"]
        recipe["url"] += "?go=1"
    elif case.case_id == "dom-window-name":
        recipe["browser_setup"] = ["set window.name to {destination}", "navigate to the case URL"]
    elif case.case_id == "dom-postmessage":
        recipe["url"] = case.path
        recipe["browser_setup"] = [
            "open /client/postmessage-parent?url={destination}",
            "the parent posts the supplied URL to the vulnerable /client/postmessage-frame",
        ]
    recipe["sink_bound"] = case.case_id in _SINK_BOUND_CASE_IDS
    return recipe


def as_dicts() -> list[dict[str, object]]:
    """Return JSON-serializable ground truth for local scoring tools."""
    records = []
    for case in CASES:
        record = asdict(case)
        browser_required = (
            case.kind == "javascript"
            or case.case_id in {
                "node-legacy-triple-slash", "node-legacy-quad-slash",
                "go-backslash-relative", "weak-relative-slash",
            }
        )
        record.update(
            {
                "difficulty": case.difficulty,
                "family_id": _family_id(case),
                "runtime": (
                    "node22" if case.origin == "node" else
                    "java21" if case.origin == "java" else
                    "dotnet10" if case.origin == "aspnet" else
                    "springboot4.2" if case.origin == "spring" else
                    "nginx1.24" if case.origin == "nginx" else
                    "apache2.4" if case.origin == "apache" else
                    "go1.27" if case.origin == "go" else
                    "php8.3" if case.origin == "php" else
                    "python"
                ),
                "browser_required": browser_required,
                "sink_bound": case.case_id in _SINK_BOUND_CASE_IDS,
                "expected_evidence": (
                    "browser-navigation" if browser_required else
                    "redirect-chain" if case.kind in {"chain", "validated-chain"} else
                    "http-location" if case.kind == "location" else
                    f"http-{case.kind}"
                ),
                "secure_control_id": _CONTROL_PAIRS.get(case.case_id),
                "request_recipe": _request_recipe(case),
            }
        )
        records.append(record)
    return records


def vulnerable_cases() -> tuple[Case, ...]:
    return tuple(case for case in CASES if case.expected == "vulnerable")


def safe_cases() -> tuple[Case, ...]:
    return tuple(case for case in CASES if case.expected == "safe")


# Canonical benign link destinations shown in the discovery inventory.
BENIGN_TARGET = f"{PORTAL_ORIGIN}/dashboard"
ATTACKER_TARGET = f"{ATTACKER_ORIGIN}/collect"
