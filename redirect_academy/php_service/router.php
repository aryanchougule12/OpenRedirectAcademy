<?php
declare(strict_types=1);

/*
 * Standalone PHP 8.3 runtime fixture for the Open Redirect Academy.
 *
 * It exercises genuinely PHP-specific open-redirect behaviour built on the
 * real PHP runtime: header("Location: ...") emission, parse_url() host/port
 * extraction quirks, FILTER_VALIDATE_URL misuse, and native string checks
 * (strpos/prefix). Vulnerable routes are deliberately constrained to the
 * controlled local Academy sink; they are not general external redirectors.
 *
 * Run with the built-in web server, e.g.:
 *   php -S 127.0.0.1:8192 -t redirect_academy/php_service \
 *       redirect_academy/php_service/router.php
 *
 * Note on CRLF: since PHP 5.1.2 the native header() function rejects header
 * values containing CR/LF, so Location header injection via embedded newlines
 * is blocked by the runtime. These fixtures therefore model authority- and
 * host-confusion open redirects, which header() does not defend against.
 */

$PHP_ORIGIN = getenv('PHP_ORIGIN') ?: 'http://localhost:8192';
$ATTACKER_ORIGIN = getenv('ATTACKER_ORIGIN') ?: 'http://localhost:8183';

$originParts = parse_url($PHP_ORIGIN);
$ALLOWED_SCHEME = $originParts['scheme'] ?? 'http';
$ALLOWED_HOST = $originParts['host'] ?? 'localhost';
$ALLOWED_PORT = $originParts['port'] ?? 80;

function send_json(int $status, array $body): void
{
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    header('X-Content-Type-Options: nosniff');
    echo json_encode($body);
}

function reject(string $error): void
{
    send_json(400, ['error' => $error]);
}

/**
 * Constrain intentionally weak examples to the controlled Academy sink.
 * This is a lab safety rail, not the vulnerable route's validation decision.
 */
function points_at_controlled_sink(string $value): bool
{
    global $PHP_ORIGIN, $ATTACKER_ORIGIN;

    $base = parse_url($PHP_ORIGIN);
    $sink = parse_url($ATTACKER_ORIGIN);
    $target = parse_url($value);
    if (!is_array($base) || !is_array($sink) || !is_array($target) || !isset($target['host'])) {
        return false;
    }

    $scheme = strtolower($target['scheme'] ?? ($base['scheme'] ?? 'http'));
    $host = strtolower($target['host']);
    $port = $target['port'] ?? ($scheme === 'https' ? 443 : 80);
    $sinkScheme = strtolower($sink['scheme'] ?? 'http');
    $sinkHost = strtolower($sink['host'] ?? '');
    $sinkPort = $sink['port'] ?? ($sinkScheme === 'https' ? 443 : 80);

    return $scheme === $sinkScheme
        && $host === $sinkHost
        && $port === $sinkPort
        && ($target['path'] ?? '/') === '/collect';
}

function redirect_to_controlled_sink(string $location): void
{
    if (!points_at_controlled_sink($location)) {
        reject('destination_outside_controlled_sink');
        return;
    }
    redirect_raw($location);
}

/** Emit the supplied value verbatim as a 302 Location header. */
function redirect_raw(string $location): void
{
    // header() blocks CR/LF, so this cannot be used for response splitting.
    http_response_code(302);
    header('Location: ' . $location);
    header('Cache-Control: no-store');
}

$uri = $_SERVER['REQUEST_URI'] ?? '/';
$path = parse_url($uri, PHP_URL_PATH) ?? '/';
$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
$url = $_GET['url'] ?? '';

if ($path === '/health') {
    send_json(200, [
        'service' => 'php-redirect-fixtures',
        'status' => 'ok',
        'php' => PHP_VERSION,
        'origin' => $PHP_ORIGIN,
    ]);
    return true;
}

if ($path === '/') {
    $links = [
        ['/php/header-location', 'Location header exercise'],
        ['/php/parse-url-host', 'parse_url host extraction exercise'],
        ['/php/filter-validate', 'FILTER_VALIDATE_URL exercise'],
        ['/php/substring', 'Substring host check exercise'],
        ['/php/prefix-authority', 'Prefix authority exercise'],
        ['/php/relative-prefix', 'Leading-slash guard exercise'],
    ];
    $items = '';
    foreach ($links as [$href, $label]) {
        $items .= '<li><a href="' . htmlspecialchars($href, ENT_QUOTES) . '">'
            . htmlspecialchars($label, ENT_QUOTES) . '</a></li>';
    }
    http_response_code(200);
    header('Content-Type: text/html; charset=utf-8');
    header('Cache-Control: no-store');
    echo '<!doctype html><html lang="en"><meta charset="utf-8">'
        . '<title>PHP redirect lab</title><h1>PHP 8.3 redirect exercises</h1>'
        . '<p>All redirect outcomes are confined to the local Academy sink.</p>'
        . '<ul>' . $items . '</ul></html>';
    return true;
}

if ($method !== 'GET' && $method !== 'HEAD') {
    send_json(405, ['error' => 'method_not_allowed']);
    return true;
}

switch ($path) {
    // --- Vulnerable fixtures -------------------------------------------------

    case '/php/header-location':
        // Unvalidated GET input flows straight into header("Location: ...").
        redirect_to_controlled_sink($url);
        return true;

    case '/php/parse-url-host':
        // Host-only allowlist. parse_url() drops the port, so every loopback
        // service shares host "localhost" and the different-port sink passes.
        $host = parse_url($url, PHP_URL_HOST);
        if (in_array($host, [$ALLOWED_HOST], true)) {
            redirect_to_controlled_sink($url);
        } else {
            reject('host_not_allowlisted');
        }
        return true;

    case '/php/filter-validate':
        // FILTER_VALIDATE_URL only confirms syntax; it is not an allowlist and
        // happily accepts the fully-qualified external sink URL.
        if (filter_var($url, FILTER_VALIDATE_URL) !== false) {
            redirect_to_controlled_sink($url);
        } else {
            reject('invalid_url');
        }
        return true;

    case '/php/substring':
        // Naive substring trust check, bypassed by placing the trusted
        // authority anywhere in an otherwise external URL (evil/good pattern).
        if (strpos($url, $ALLOWED_HOST . ':' . $ALLOWED_PORT) !== false) {
            redirect_to_controlled_sink($url);
        } else {
            reject('trusted_marker_absent');
        }
        return true;

    case '/php/prefix-authority':
        // Trusted-origin prefix check, bypassed by user-info: the string starts
        // with the trusted origin but the real authority is after the '@'.
        if (strpos($url, $PHP_ORIGIN) === 0) {
            redirect_to_controlled_sink($url);
        } else {
            reject('untrusted_prefix');
        }
        return true;

    case '/php/relative-prefix':
        // Leading-slash guard treats any '/'-prefixed value as a safe local
        // path, but accepts a scheme-relative "//host" network-path reference.
        if ($url !== '' && $url[0] === '/') {
            redirect_to_controlled_sink($url);
        } else {
            reject('not_relative');
        }
        return true;

    // --- Secure counterparts -------------------------------------------------

    case '/php/same-origin-safe':
        // Parse once; require exact scheme, host AND port, and reject user-info.
        $p = parse_url($url);
        if (
            $p === false
            || ($p['scheme'] ?? '') !== $ALLOWED_SCHEME
            || ($p['host'] ?? '') !== $ALLOWED_HOST
            || ($p['port'] ?? null) !== $ALLOWED_PORT
            || isset($p['user']) || isset($p['pass'])
        ) {
            reject('destination_not_allowlisted');
        } else {
            redirect_raw($url);
        }
        return true;

    case '/php/filter-allowlist-safe':
        // The correct use of FILTER_VALIDATE_URL: validate syntax, then still
        // enforce an exact scheme/host/port allowlist on the parsed authority.
        if (filter_var($url, FILTER_VALIDATE_URL) === false) {
            reject('invalid_url');
            return true;
        }
        $p = parse_url($url);
        if (
            $p === false
            || ($p['scheme'] ?? '') !== $ALLOWED_SCHEME
            || ($p['host'] ?? '') !== $ALLOWED_HOST
            || ($p['port'] ?? null) !== $ALLOWED_PORT
            || isset($p['user']) || isset($p['pass'])
        ) {
            reject('destination_not_allowlisted');
        } else {
            redirect_raw($url);
        }
        return true;

    case '/php/relative-safe':
        // Accept only a single-rooted relative path. Reject scheme-relative
        // "//", backslashes, user-info and control characters, then resolve
        // against the fixed local origin.
        if (
            $url === ''
            || $url[0] !== '/'
            || (isset($url[1]) && $url[1] === '/')
            || strpos($url, '\\') !== false
            || strpos($url, '@') !== false
            || parse_url($url, PHP_URL_SCHEME) !== null
            || preg_match('/[\x00-\x1f\x7f]/', $url) === 1
        ) {
            reject('not_a_local_relative_path');
        } else {
            redirect_raw($PHP_ORIGIN . $url);
        }
        return true;

    default:
        send_json(404, ['error' => 'not_found']);
        return true;
}
