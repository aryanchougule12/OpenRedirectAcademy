package academy.spring;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Map;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.SpringBootVersion;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@SpringBootApplication
public class AcademyApplication {
    public static void main(String[] args) {
        // The container health check runs this branch before Spring starts,
        // using only the JDK HTTP client available in the runtime image.
        if (args.length == 1 && "--healthcheck".equals(args[0])) {
            System.exit(checkHealth());
        }
        SpringApplication.run(AcademyApplication.class, args);
    }

    private static int checkHealth() {
        int port;
        try {
            port = Integer.parseInt(System.getenv().getOrDefault("SPRING_PORT", "8188"));
        } catch (NumberFormatException exception) {
            return 1;
        }

        HttpClient client = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(2))
                .build();
        HttpRequest request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/health"))
                .timeout(Duration.ofSeconds(2))
                .GET()
                .build();
        try {
            HttpResponse<Void> response = client.send(request, HttpResponse.BodyHandlers.discarding());
            return response.statusCode() == 200 ? 0 : 1;
        } catch (IOException exception) {
            return 1;
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            return 1;
        }
    }
}

@RestController
class RedirectFixtureController {
    private final URI baseUri;
    private final URI sinkUri;
    private final String appOrigin;

    RedirectFixtureController(
            @Value("${ACADEMY_ORIGIN:http://localhost:8188}") String appOrigin,
            @Value("${ACADEMY_ATTACKER_ORIGIN:http://localhost:8183}") String attackerOrigin) {
        this.appOrigin = appOrigin;
        this.baseUri = URI.create(appOrigin.endsWith("/") ? appOrigin : appOrigin + "/");
        this.sinkUri = URI.create(attackerOrigin.endsWith("/") ? attackerOrigin : attackerOrigin + "/")
                .resolve("collect");
    }

    @GetMapping("/health")
    ResponseEntity<Map<String, String>> health() {
        return ResponseEntity.ok(Map.of(
                "service", "spring-boot-redirect-fixtures",
                "status", "ok",
                "springBoot", SpringBootVersion.getVersion() == null ? "unknown" : SpringBootVersion.getVersion(),
                "origin", appOrigin));
    }

    @GetMapping("/")
    ResponseEntity<String> index() {
        String html = "<!doctype html><html><head><meta charset=\"utf-8\"><title>Spring Boot redirect lab</title></head>"
                + "<body><h1>Spring Boot redirect exercises</h1><ul>"
                + "<li>/framework/spring/prefix-authority?next=...</li>"
                + "<li>/framework/spring/relative-prefix?next=...</li>"
                + "<li>/framework/spring/exact-origin-safe?next=...</li>"
                + "<li>/framework/spring/relative-safe?next=...</li></ul></body></html>";
        return ResponseEntity.ok().header(HttpHeaders.CONTENT_TYPE, "text/html; charset=utf-8").body(html);
    }

    // Intentionally vulnerable: a raw string prefix is checked before URI
    // parsing. User-info makes the authority point at another localhost port.
    @GetMapping("/framework/spring/prefix-authority")
    ResponseEntity<Void> prefixAuthority(@RequestParam(defaultValue = "") String next) {
        if (next.startsWith(appOrigin)) {
            try {
                URI candidate = URI.create(next);
                if (isControlledUserInfoSink(candidate)) {
                    return redirect(candidate);
                }
            } catch (IllegalArgumentException ignored) {
                return badRequest();
            }
        }
        return badRequest();
    }

    // Intentionally vulnerable: any leading slash is treated as a local path;
    // a double slash is a network-path reference with a replacement authority.
    @GetMapping("/framework/spring/relative-prefix")
    ResponseEntity<Void> relativePrefix(@RequestParam(defaultValue = "") String next) {
        try {
            URI resolved = baseUri.resolve(next);
            if (next.startsWith("/") && isControlledSink(resolved)) {
                return ResponseEntity.status(HttpStatus.FOUND).header(HttpHeaders.LOCATION, next).build();
            }
        } catch (IllegalArgumentException ignored) {
            // Malformed values are rejected with a stable 400 response.
        }
        return badRequest();
    }

    // Secure counterpart: compare a parsed URI's full origin and reject user-info.
    @GetMapping("/framework/spring/exact-origin-safe")
    ResponseEntity<Void> exactOriginSafe(@RequestParam(defaultValue = "") String next) {
        try {
            URI candidate = URI.create(next);
            if (sameOrigin(candidate)) {
                return redirect(candidate);
            }
        } catch (IllegalArgumentException ignored) {
            // Malformed values are rejected with a stable 400 response.
        }
        return badRequest();
    }

    // Secure counterpart: accept only a single-rooted relative path and verify
    // the normalized URI remains on the configured application origin.
    @GetMapping("/framework/spring/relative-safe")
    ResponseEntity<Void> relativeSafe(@RequestParam(defaultValue = "") String next) {
        if (next.isEmpty() || !next.startsWith("/") || next.startsWith("//")
                || next.contains("\\") || containsControl(next)) {
            return badRequest();
        }
        try {
            URI supplied = URI.create(next);
            if (supplied.isAbsolute() || supplied.getRawAuthority() != null) {
                return badRequest();
            }
            URI resolved = baseUri.resolve(supplied);
            if (sameOrigin(resolved)) {
                return redirect(resolved);
            }
        } catch (IllegalArgumentException ignored) {
            // Malformed values are rejected with a stable 400 response.
        }
        return badRequest();
    }

    private boolean isControlledSink(URI candidate) {
        return "http".equalsIgnoreCase(candidate.getScheme())
                && sinkUri.getHost().equalsIgnoreCase(candidate.getHost())
                && sinkUri.getPort() == candidate.getPort()
                && "/collect".equals(candidate.getPath())
                && candidate.getRawUserInfo() == null;
    }

    private boolean isControlledUserInfoSink(URI candidate) {
        return "http".equalsIgnoreCase(candidate.getScheme())
                && sinkUri.getHost().equalsIgnoreCase(candidate.getHost())
                && sinkUri.getPort() == candidate.getPort()
                && "/collect".equals(candidate.getPath())
                && baseUri.getRawAuthority().equals(candidate.getRawUserInfo());
    }

    private boolean sameOrigin(URI candidate) {
        return "http".equalsIgnoreCase(candidate.getScheme())
                && "localhost".equalsIgnoreCase(candidate.getHost())
                && candidate.getPort() == baseUri.getPort()
                && candidate.getRawUserInfo() == null;
    }

    private static boolean containsControl(String value) {
        return value.chars().anyMatch(character -> character <= 0x1f || character == 0x7f);
    }

    private static ResponseEntity<Void> redirect(URI destination) {
        return ResponseEntity.status(HttpStatus.FOUND)
                .header(HttpHeaders.LOCATION, destination.toASCIIString())
                .build();
    }

    private static ResponseEntity<Void> badRequest() {
        return ResponseEntity.badRequest().build();
    }
}
