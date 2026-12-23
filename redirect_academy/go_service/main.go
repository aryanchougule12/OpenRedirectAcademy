// Command goservice is a runtime-backed Go net/http fixture for the Open
// Redirect Academy. It exercises redirect-validation mistakes that are
// specific to the Go standard library's net/url and net/http packages.
//
// Every deliberately vulnerable route is constrained to the local Academy
// sink so the fixture cannot be repurposed as a general external redirector.
// Secure counterparts demonstrate explicit, exact-origin validation.
//
// Only the Go standard library is used, so `go build` needs no network access.
package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"time"
)

func getenv(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

var (
	bindHost       = getenv("GO_BIND", "127.0.0.1")
	port           = getenv("GO_PORT", "8191")
	goOrigin       = getenv("GO_ORIGIN", "http://localhost:"+port)
	attackerOrigin = getenv("ATTACKER_ORIGIN", "http://localhost:8183")
)

// Authorities derived from configuration. sinkAuthority is the controlled
// Academy sink ("localhost:8183"); goAuthority is this service's own origin
// ("localhost:<port>").
var (
	sinkAuthority = mustHost(attackerOrigin)
	sinkPort      = mustPort(attackerOrigin)
	goPort        = mustPort(goOrigin)
	// goBase is this service's origin parsed as a base URL. It is used to
	// resolve a candidate reference the way a browser would before the sink
	// safety rail is checked.
	goBase = mustParse(goOrigin)
)

func mustParse(origin string) *url.URL {
	u, err := url.Parse(origin)
	if err != nil {
		panic(err)
	}
	return u
}

func mustHost(origin string) string {
	return mustParse(origin).Host
}

func mustPort(origin string) string {
	return mustParse(origin).Port()
}

const sinkPath = "/collect"

func hasControl(value string) bool {
	for _, r := range value {
		if r <= 0x1f || r == 0x7f {
			return true
		}
	}
	return false
}

// emit sends a 302 whose Location is set verbatim. The deliberately vulnerable
// routes use this so that the exact crafted value reaches the client, letting a
// browser apply its own (WHATWG) normalization to the Location header.
func emit(w http.ResponseWriter, location string) {
	w.Header().Set("Location", location)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", "0")
	w.WriteHeader(http.StatusFound)
}

func reject(w http.ResponseWriter, reason string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": reason})
}

func sendJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func next(r *http.Request) string {
	return r.URL.Query().Get("next")
}

// pointsAtSink reports whether value, resolved against this service's origin the
// way a browser resolves a Location header, targets the exact controlled sink
// authority and collection path. It covers absolute, userinfo and scheme-relative
// forms alike. The vulnerable fixtures use it only as a safety rail, never as
// their (flawed) validation decision.
func pointsAtSink(value string) bool {
	ref, err := url.Parse(value)
	if err != nil {
		return false
	}
	resolved := goBase.ResolveReference(ref)
	return resolved.Scheme == "http" && resolved.Host == sinkAuthority && resolved.Path == sinkPath
}

// --- Vulnerable routes -----------------------------------------------------

// vulnHTTPRedirect passes unvalidated input straight to http.Redirect.
func vulnHTTPRedirect(w http.ResponseWriter, r *http.Request) {
	value := next(r)
	if !pointsAtSink(value) {
		reject(w, "rejected_by_sink_guard")
		return
	}
	// The classic mistake: user input flows directly into http.Redirect.
	http.Redirect(w, r, value, http.StatusFound)
}

// vulnParseRequestURI validates with url.ParseRequestURI and treats an empty
// parsed Host as a "safe relative path". Go's ParseRequestURI reports an empty
// Host for a scheme-relative "//host/path" value, while url.Parse (and every
// browser) reads "host" as the authority -- a real net/url differential.
func vulnParseRequestURI(w http.ResponseWriter, r *http.Request) {
	value := next(r)
	u, err := url.ParseRequestURI(value)
	if err != nil {
		reject(w, "invalid_url")
		return
	}
	if u.Host != "" {
		reject(w, "rejected_absolute_authority")
		return
	}
	// Developer concludes: no authority parsed => safe same-origin path.
	if pointsAtSink(value) {
		emit(w, value)
		return
	}
	reject(w, "rejected_by_sink_guard")
}

// vulnPrefixAuthority checks the raw string prefix against the trusted origin.
// A userinfo component ("http://localhost:<goPort>@localhost:<sinkPort>/...")
// keeps the prefix intact while url.Parse reads the authority after the "@".
func vulnPrefixAuthority(w http.ResponseWriter, r *http.Request) {
	value := next(r)
	// Flawed trusted-origin check: a raw string prefix.
	if !strings.HasPrefix(value, goOrigin) {
		reject(w, "rejected_by_prefix_check")
		return
	}
	if pointsAtSink(value) {
		emit(w, value)
		return
	}
	reject(w, "rejected_by_sink_guard")
}

// vulnHostOnly checks only u.Hostname() and ignores the port, so a different
// service on the same host (the sink's port) is accepted.
func vulnHostOnly(w http.ResponseWriter, r *http.Request) {
	value := next(r)
	u, err := url.Parse(value)
	if err != nil {
		reject(w, "invalid_url")
		return
	}
	// Flawed: host is checked, the port is not.
	if u.Scheme != "http" || u.Hostname() != "localhost" || u.User != nil {
		reject(w, "rejected_by_host_only_check")
		return
	}
	// Safety rail: only the known sink port, not arbitrary local services.
	if u.Port() == sinkPort && u.Path == sinkPath {
		emit(w, value)
		return
	}
	reject(w, "rejected_by_sink_guard")
}

// vulnRelativePrefix allows any value that starts with a single "/" and not
// "//", believing it is a safe relative path. Go's net/url does NOT fold a
// backslash to a forward slash, so "/\\host/path" passes the guard, yet a
// browser normalizes the backslash and treats it as "//host/path".
func vulnRelativePrefix(w http.ResponseWriter, r *http.Request) {
	value := next(r)
	if !strings.HasPrefix(value, "/") || strings.HasPrefix(value, "//") {
		reject(w, "rejected_not_relative")
		return
	}
	// Safety rail: confirm the browser-normalized form targets the sink.
	browserForm := strings.ReplaceAll(value, "\\", "/")
	if pointsAtSink(browserForm) {
		emit(w, value)
		return
	}
	reject(w, "rejected_by_sink_guard")
}

// --- Secure routes ---------------------------------------------------------

// safeExactOrigin parses the value and requires the exact Go service origin:
// http scheme, localhost host, this service's port, and no userinfo.
func safeExactOrigin(w http.ResponseWriter, r *http.Request) {
	value := next(r)
	if hasControl(value) || strings.Contains(value, "\\") {
		reject(w, "destination_not_allowlisted")
		return
	}
	u, err := url.Parse(value)
	if err != nil {
		reject(w, "invalid_url")
		return
	}
	if u.Scheme == "http" && u.Hostname() == "localhost" && u.Port() == goPort && u.User == nil {
		emit(w, u.String())
		return
	}
	reject(w, "destination_not_allowlisted")
}

// safeRelative accepts only a clean single-rooted relative path. It rejects
// backslashes, control characters, any scheme, any authority (including the
// scheme-relative "//host" form) and userinfo, then rebuilds an absolute
// same-origin Location.
func safeRelative(w http.ResponseWriter, r *http.Request) {
	value := next(r)
	if strings.Contains(value, "\\") || hasControl(value) {
		reject(w, "relative_path_required")
		return
	}
	u, err := url.Parse(value)
	if err != nil {
		reject(w, "invalid_url")
		return
	}
	if u.Scheme != "" || u.Host != "" || u.User != nil {
		reject(w, "relative_path_required")
		return
	}
	if !strings.HasPrefix(u.Path, "/") || strings.HasPrefix(u.Path, "//") {
		reject(w, "relative_path_required")
		return
	}
	location := goOrigin + u.EscapedPath()
	if u.RawQuery != "" {
		location += "?" + u.RawQuery
	}
	emit(w, location)
}

// safeHTTPRedirect is the secure counterpart of vulnHTTPRedirect: it accepts a
// clean same-origin relative path or the exact Go origin, and uses http.Redirect
// only after validation.
func safeHTTPRedirect(w http.ResponseWriter, r *http.Request) {
	value := next(r)
	if strings.Contains(value, "\\") || hasControl(value) {
		reject(w, "destination_not_allowlisted")
		return
	}
	u, err := url.Parse(value)
	if err != nil {
		reject(w, "invalid_url")
		return
	}
	switch {
	case u.Scheme == "" && u.Host == "" && u.User == nil &&
		strings.HasPrefix(u.Path, "/") && !strings.HasPrefix(u.Path, "//"):
		location := goOrigin + u.EscapedPath()
		if u.RawQuery != "" {
			location += "?" + u.RawQuery
		}
		http.Redirect(w, r, location, http.StatusFound)
	case u.Scheme == "http" && u.Hostname() == "localhost" && u.Port() == goPort && u.User == nil:
		http.Redirect(w, r, u.String(), http.StatusFound)
	default:
		reject(w, "destination_not_allowlisted")
	}
}

// --- Plumbing --------------------------------------------------------------

func index(w http.ResponseWriter, _ *http.Request) {
	paths := []string{
		"/go/http-redirect",
		"/go/http-redirect-safe",
		"/go/parse-request-uri",
		"/go/parse-request-uri-safe",
		"/go/prefix-authority",
		"/go/host-only",
		"/go/relative-prefix",
		"/go/exact-origin-safe",
		"/go/relative-safe",
	}
	var items strings.Builder
	for _, p := range paths {
		fmt.Fprintf(&items, "<li><code>%s?next=...</code></li>", p)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	fmt.Fprintf(w, "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\">"+
		"<title>Go URL parser lab</title><h1>Go net/http redirect exercises</h1>"+
		"<p>All redirect outcomes are confined to the local Academy sink.</p><ul>%s</ul></html>",
		items.String())
}

func newMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			sendJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		if r.URL.Path == "/" {
			index(w, r)
			return
		}
		sendJSON(w, http.StatusNotFound, map[string]string{"error": "not_found"})
	})
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		sendJSON(w, http.StatusOK, map[string]string{
			"service": "go-url-parser",
			"status":  "ok",
			"go":      runtime.Version(),
			"origin":  goOrigin,
		})
	})

	guarded := func(handler http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				sendJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
				return
			}
			handler(w, r)
		}
	}

	mux.HandleFunc("/go/http-redirect", guarded(vulnHTTPRedirect))
	mux.HandleFunc("/go/http-redirect-safe", guarded(safeHTTPRedirect))
	mux.HandleFunc("/go/parse-request-uri", guarded(vulnParseRequestURI))
	mux.HandleFunc("/go/parse-request-uri-safe", guarded(safeRelative))
	mux.HandleFunc("/go/prefix-authority", guarded(vulnPrefixAuthority))
	mux.HandleFunc("/go/host-only", guarded(vulnHostOnly))
	mux.HandleFunc("/go/relative-prefix", guarded(vulnRelativePrefix))
	mux.HandleFunc("/go/exact-origin-safe", guarded(safeExactOrigin))
	mux.HandleFunc("/go/relative-safe", guarded(safeRelative))
	return mux
}

func runHealthCheck() int {
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get(goOrigin + "/health")
	if err != nil {
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "--check" {
		os.Exit(runHealthCheck())
	}

	addr := net.JoinHostPort(bindHost, port)
	server := &http.Server{
		Addr:              addr,
		Handler:           newMux(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	fmt.Printf("Go URL parser fixtures listening on http://%s\n", addr)
	if err := server.ListenAndServe(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
