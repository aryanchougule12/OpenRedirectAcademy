using System.Globalization;
using System.Net.Http;

var port = int.TryParse(Environment.GetEnvironmentVariable("ASPNET_PORT"), out var configuredPort)
    ? configuredPort
    : 8187;

// The container health check reuses the runtime's HTTP client so the final
// ASP.NET image does not need curl, wget, Bash, or other shell utilities.
if (Array.Exists(args, argument => argument == "--healthcheck"))
{
    Environment.ExitCode = await CheckHealthAsync(port);
}
else
{
var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();
var appOrigin = Environment.GetEnvironmentVariable("ASPNET_ORIGIN")
    ?? $"http://localhost:{port}";
var baseUri = new Uri(appOrigin.TrimEnd('/') + "/", UriKind.Absolute);
var attackerOrigin = Environment.GetEnvironmentVariable("ATTACKER_ORIGIN")
    ?? "http://localhost:8183";
var sinkUri = new Uri(new Uri(attackerOrigin.TrimEnd('/') + "/"), "collect");

app.MapGet("/health", () => Results.Json(new
{
    service = "aspnetcore-redirect-fixtures",
    status = "ok",
    runtime = Environment.Version.ToString(),
    origin = appOrigin
}));

app.MapGet("/", () => Results.Content(
    "<!doctype html><html><head><meta charset=\"utf-8\"><title>ASP.NET Core redirect lab</title></head>" +
    "<body><h1>ASP.NET Core redirect exercises</h1><ul>" +
    "<li>/framework/aspnet/host-only?next=...</li>" +
    "<li>/framework/aspnet/relative-prefix?next=...</li>" +
    "<li>/framework/aspnet/exact-origin-safe?next=...</li>" +
    "<li>/framework/aspnet/relative-safe?next=...</li></ul></body></html>",
    "text/html; charset=utf-8"));

// Intentionally vulnerable: the check compares only the hostname and path.
// It omits the port, so a different local service on localhost is accepted.
app.MapGet("/framework/aspnet/host-only", (HttpRequest request) =>
{
    var next = request.Query["next"].ToString();
    if (Uri.TryCreate(next, UriKind.Absolute, out var target)
        && target.Scheme.Equals(Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase)
        && target.Host.Equals("localhost", StringComparison.OrdinalIgnoreCase)
        // Keep the demonstration inside the Academy sink while omitting the
        // application-origin port comparison that causes the vulnerability.
        && target.Port == sinkUri.Port
        && string.IsNullOrEmpty(target.UserInfo)
        && target.AbsolutePath.Equals("/collect", StringComparison.Ordinal))
    {
        return Results.Redirect(next);
    }

    return Results.BadRequest(new { error = "rejected_by_host_only_check" });
});

// Intentionally vulnerable: StartsWith("/") accepts network-path references
// (//host/path), which browsers interpret as a new authority.
app.MapGet("/framework/aspnet/relative-prefix", (HttpRequest request) =>
{
    var next = request.Query["next"].ToString();
    if (next.StartsWith("/", StringComparison.Ordinal)
        && Uri.TryCreate(baseUri, next, out var resolved)
        && resolved.Host.Equals(sinkUri.Host, StringComparison.OrdinalIgnoreCase)
        && resolved.Port == sinkUri.Port
        && resolved.AbsolutePath.Equals("/collect", StringComparison.Ordinal)
        && string.IsNullOrEmpty(resolved.UserInfo))
    {
        return Results.Redirect(next);
    }

    return Results.BadRequest(new { error = "relative_path_required" });
});

// Secure counterpart: exact origin comparison includes scheme, host, port and
// rejects user-info. This control intentionally does not accept the sink port.
app.MapGet("/framework/aspnet/exact-origin-safe", (HttpRequest request) =>
{
    var next = request.Query["next"].ToString();
    if (Uri.TryCreate(next, UriKind.Absolute, out var target)
        && IsExactOrigin(target, baseUri))
    {
        return Results.Redirect(target.AbsoluteUri);
    }

    return Results.BadRequest(new { error = "destination_not_allowlisted" });
});

// Secure counterpart: only a single-rooted local path is accepted. Resolve it
// once and verify that it remains on the configured application origin.
app.MapGet("/framework/aspnet/relative-safe", (HttpRequest request) =>
{
    var next = request.Query["next"].ToString();
    if (string.IsNullOrEmpty(next)
        || !next.StartsWith("/", StringComparison.Ordinal)
        || next.StartsWith("//", StringComparison.Ordinal)
        || next.Contains('\\')
        || ContainsControl(next)
        || !Uri.TryCreate(next, UriKind.Relative, out var relative))
    {
        return Results.BadRequest(new { error = "single_rooted_relative_path_required" });
    }

    var resolved = new Uri(baseUri, relative);
    if (!IsExactOrigin(resolved, baseUri))
    {
        return Results.BadRequest(new { error = "destination_not_allowlisted" });
    }

    return Results.Redirect(resolved.PathAndQuery + resolved.Fragment);
});

app.Run();
}

static bool IsExactOrigin(Uri candidate, Uri expected) =>
    candidate.IsAbsoluteUri
    && candidate.Scheme.Equals(expected.Scheme, StringComparison.OrdinalIgnoreCase)
    && candidate.Host.Equals(expected.Host, StringComparison.OrdinalIgnoreCase)
    && candidate.Port == expected.Port
    && string.IsNullOrEmpty(candidate.UserInfo);

static bool ContainsControl(string value) => value.Any(character =>
    char.GetUnicodeCategory(character) == UnicodeCategory.Control);

static async Task<int> CheckHealthAsync(int port)
{
    try
    {
        using var client = new HttpClient { Timeout = TimeSpan.FromSeconds(2) };
        using var response = await client.GetAsync($"http://127.0.0.1:{port}/health");
        return response.IsSuccessStatusCode ? 0 : 1;
    }
    catch (HttpRequestException)
    {
        return 1;
    }
    catch (TaskCanceledException)
    {
        return 1;
    }
}
