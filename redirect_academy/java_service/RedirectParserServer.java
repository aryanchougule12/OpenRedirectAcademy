import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;

/**
 * Runtime-backed Java URI parser exercises. Vulnerable routes are restricted
 * to the local Academy sink; secure routes demonstrate explicit authority and
 * relative-reference validation.
 */
public final class RedirectParserServer {
    private static final String BIND = System.getenv().getOrDefault("JAVA_BIND", "127.0.0.1");
    private static final int PORT = Integer.parseInt(System.getenv().getOrDefault("JAVA_PORT", "8186"));
    private static final String JAVA_ORIGIN = System.getenv().getOrDefault(
            "JAVA_ORIGIN", "http://localhost:" + PORT);
    private static final String ATTACKER_ORIGIN = System.getenv().getOrDefault(
            "ATTACKER_ORIGIN", "http://localhost:8183");
    private static final URI BASE_URI = URI.create(JAVA_ORIGIN + "/");
    private static final URI SINK_URI = URI.create(ATTACKER_ORIGIN + "/collect");

    private RedirectParserServer() {}

    public static void main(String[] args) throws Exception {
        if (args.length > 0 && "--check".equals(args[0])) {
            healthCheck();
            return;
        }

        HttpServer server = HttpServer.create(new InetSocketAddress(BIND, PORT), 32);
        server.createContext("/", RedirectParserServer::handle);
        server.setExecutor(null);
        server.start();
        System.out.printf("Java URI parser fixtures listening on http://%s:%d%n", BIND, PORT);
        Runtime.getRuntime().addShutdownHook(new Thread(() -> server.stop(0)));
    }

    private static void healthCheck() throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(JAVA_ORIGIN + "/health"))
                .timeout(Duration.ofSeconds(2)).GET().build();
        HttpResponse<Void> response = HttpClient.newHttpClient().send(
                request, HttpResponse.BodyHandlers.discarding());
        if (response.statusCode() != 200) {
            System.exit(1);
        }
    }

    private static void handle(HttpExchange exchange) throws IOException {
        try {
            if (!"GET".equals(exchange.getRequestMethod()) && !"HEAD".equals(exchange.getRequestMethod())) {
                sendJson(exchange, 405, "{\"error\":\"method_not_allowed\"}");
                return;
            }

            String path = exchange.getRequestURI().getPath();
            if ("/health".equals(path)) {
                sendJson(exchange, 200, "{\"service\":\"java-uri-parser\",\"status\":\"ok\",\"java\":\""
                        + System.getProperty("java.version") + "\",\"origin\":\"" + JAVA_ORIGIN + "\"}");
                return;
            }
            if ("/".equals(path)) {
                sendHtml(exchange, "<!doctype html><html><head><meta charset=\"utf-8\"><title>Java URI parser lab</title></head>"
                        + "<body><h1>Java URI parser exercises</h1><p>Redirect outcomes are limited to the local Academy sink.</p>"
                        + "<ul><li>/framework/java/uri-host-only?next=...</li>"
                        + "<li>/framework/java/uri-resolve?next=...</li>"
                        + "<li>/framework/java/exact-origin-safe?next=...</li>"
                        + "<li>/framework/java/relative-safe?next=...</li></ul></body></html>");
                return;
            }

            String value = query(exchange.getRequestURI()).getOrDefault("next", "");
            switch (path) {
                case "/framework/java/uri-host-only" -> vulnerableHostOnly(exchange, value);
                case "/framework/java/uri-resolve" -> vulnerableResolve(exchange, value);
                case "/framework/java/exact-origin-safe" -> safeExactOrigin(exchange, value);
                case "/framework/java/relative-safe" -> safeRelative(exchange, value);
                default -> sendJson(exchange, 404, "{\"error\":\"not_found\"}");
            }
        } catch (IllegalArgumentException exception) {
            sendJson(exchange, 400, "{\"error\":\"invalid_url\"}");
        } catch (Exception exception) {
            sendJson(exchange, 400, "{\"error\":\"rejected\"}");
        }
    }

    private static Map<String, String> query(URI requestUri) {
        Map<String, String> values = new HashMap<>();
        String raw = requestUri.getRawQuery();
        if (raw == null || raw.isEmpty()) {
            return values;
        }
        for (String part : raw.split("&")) {
            String[] pair = part.split("=", 2);
            String key = URLDecoder.decode(pair[0], StandardCharsets.UTF_8);
            String value = pair.length == 2
                    ? URLDecoder.decode(pair[1], StandardCharsets.UTF_8) : "";
            values.putIfAbsent(key, value);
        }
        return values;
    }

    private static void vulnerableHostOnly(HttpExchange exchange, String value) throws Exception {
        URI supplied = new URI(value);
        // Deliberately weak: host is checked, but the port is not.
        if ("http".equalsIgnoreCase(supplied.getScheme())
                && "localhost".equalsIgnoreCase(supplied.getHost())
                // Permit only the known sink port, not arbitrary local services.
                && supplied.getPort() == SINK_URI.getPort()
                && supplied.getRawUserInfo() == null
                && "/collect".equals(supplied.getPath())) {
            redirect(exchange, supplied.toASCIIString());
            return;
        }
        sendJson(exchange, 400, "{\"error\":\"rejected_by_host_only_check\"}");
    }

    private static void vulnerableResolve(HttpExchange exchange, String value) throws Exception {
        URI supplied = new URI(value);
        // Deliberately weak: a non-absolute URI is treated as a relative path,
        // but URI.resolve accepts a network-path reference that replaces host.
        if (!supplied.isAbsolute()) {
            URI resolved = BASE_URI.resolve(supplied);
            if (sameSink(resolved)) {
                redirect(exchange, resolved.toASCIIString());
                return;
            }
        }
        sendJson(exchange, 400, "{\"error\":\"rejected_by_uri_resolve_fixture\"}");
    }

    private static void safeExactOrigin(HttpExchange exchange, String value) throws Exception {
        URI supplied = new URI(value);
        if (isExactJavaOrigin(supplied)) {
            redirect(exchange, supplied.toASCIIString());
            return;
        }
        sendJson(exchange, 400, "{\"error\":\"destination_not_allowlisted\"}");
    }

    private static void safeRelative(HttpExchange exchange, String value) throws Exception {
        URI supplied = new URI(value);
        String rawPath = supplied.getRawPath();
        if (supplied.isAbsolute() || supplied.getRawAuthority() != null
                || rawPath == null || !rawPath.startsWith("/") || rawPath.startsWith("//")
                || value.indexOf('\\') >= 0 || containsControl(value)) {
            sendJson(exchange, 400, "{\"error\":\"relative_path_required\"}");
            return;
        }
        URI resolved = BASE_URI.resolve(supplied);
        if (!isExactJavaOrigin(resolved)) {
            sendJson(exchange, 400, "{\"error\":\"destination_not_allowlisted\"}");
            return;
        }
        redirect(exchange, resolved.toASCIIString());
    }

    private static boolean isExactJavaOrigin(URI uri) {
        return "http".equalsIgnoreCase(uri.getScheme())
                && "localhost".equalsIgnoreCase(uri.getHost())
                && uri.getPort() == PORT
                && uri.getRawUserInfo() == null;
    }

    private static boolean sameSink(URI uri) {
        return "http".equalsIgnoreCase(uri.getScheme())
                && "localhost".equalsIgnoreCase(uri.getHost())
                && uri.getPort() == SINK_URI.getPort()
                && "/collect".equals(uri.getPath());
    }

    private static boolean containsControl(String value) {
        return value.chars().anyMatch(character -> character <= 0x1f || character == 0x7f);
    }

    private static void redirect(HttpExchange exchange, String location) throws IOException {
        exchange.getResponseHeaders().set("Location", location);
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        exchange.sendResponseHeaders(302, -1);
        exchange.close();
    }

    private static void sendJson(HttpExchange exchange, int status, String body) throws IOException {
        send(exchange, status, body, "application/json; charset=utf-8");
    }

    private static void sendHtml(HttpExchange exchange, String body) throws IOException {
        send(exchange, 200, body, "text/html; charset=utf-8");
    }

    private static void send(HttpExchange exchange, int status, String body, String contentType)
            throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", contentType);
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        exchange.getResponseHeaders().set("X-Content-Type-Options", "nosniff");
        exchange.sendResponseHeaders(status, bytes.length);
        exchange.getResponseBody().write(bytes);
        exchange.close();
    }
}
