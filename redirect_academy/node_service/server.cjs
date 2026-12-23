'use strict';

// Standalone Node.js runtime fixture. It uses only Node's built-in modules.
// Deliberately vulnerable routes are constrained to the local Academy sink.
const http = require('node:http');
const legacyUrl = require('node:url');
const { URL } = require('node:url');

const HOST = process.env.NODE_BIND || '127.0.0.1';
const PORT = Number.parseInt(process.env.NODE_PORT || '8185', 10);
const NODE_ORIGIN = process.env.NODE_ORIGIN || `http://localhost:${PORT}`;
const ATTACKER_ORIGIN = process.env.ATTACKER_ORIGIN || 'http://localhost:8183';
const SINK_AUTHORITY = new URL(ATTACKER_ORIGIN).host;
const TRIPLE_PATH = `/${SINK_AUTHORITY}/collect`;
const QUAD_PATH = `//${SINK_AUTHORITY}/collect`;

function sendJson(response, statusCode, body) {
  response.writeHead(statusCode, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
  });
  response.end(JSON.stringify(body));
}

function sendHtml(response, body) {
  response.writeHead(200, {
    'content-type': 'text/html; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
  });
  response.end(body);
}

function redirect(response, location) {
  response.writeHead(302, {
    location,
    'cache-control': 'no-store',
    'content-length': '0',
  });
  response.end();
}

function readInput(requestUrl) {
  const parsed = new URL(requestUrl, NODE_ORIGIN);
  return parsed.searchParams.get('next') || '';
}

function legacyRoute(response, value, expectedPath) {
  let parsed;
  try {
    parsed = legacyUrl.parse(value);
  } catch {
    sendJson(response, 400, { error: 'invalid_url' });
    return;
  }

  // Intentionally flawed: an empty hostname is treated as a local relative
  // authority. Restrict the exact legacy pathname to the controlled sink so
  // this fixture cannot be repurposed as an arbitrary external redirect.
  if (
    parsed.protocol !== 'http:' ||
    parsed.hostname !== '' ||
    parsed.pathname !== expectedPath
  ) {
    sendJson(response, 400, { error: 'rejected_by_legacy_fixture' });
    return;
  }

  // The raw value is emitted unchanged. Browsers apply WHATWG URL parsing to
  // the Location value, turning the empty-authority form into the sink origin.
  redirect(response, value);
}

function whatwgRoute(response, value) {
  let parsed;
  try {
    parsed = new URL(value, NODE_ORIGIN);
  } catch {
    sendJson(response, 400, { error: 'invalid_url' });
    return;
  }

  // Secure counterpart: resolve once using WHATWG semantics, require an exact
  // origin, reject userinfo, and redirect to the canonical serialization.
  if (
    parsed.origin !== NODE_ORIGIN ||
    parsed.protocol !== 'http:' ||
    parsed.username !== '' ||
    parsed.password !== ''
  ) {
    sendJson(response, 400, { error: 'destination_not_allowlisted' });
    return;
  }
  redirect(response, parsed.href);
}

function comparison(value) {
  let legacy;
  try {
    const parsed = legacyUrl.parse(value);
    legacy = {
      protocol: parsed.protocol,
      host: parsed.host,
      hostname: parsed.hostname,
      pathname: parsed.pathname,
      href: parsed.href,
    };
  } catch (error) {
    legacy = { error: error.message };
  }

  let whatwg;
  try {
    const parsed = new URL(value, NODE_ORIGIN);
    whatwg = {
      origin: parsed.origin,
      hostname: parsed.hostname,
      pathname: parsed.pathname,
      href: parsed.href,
    };
  } catch (error) {
    whatwg = { error: error.message };
  }
  return { input: value, legacy, whatwg };
}

const server = http.createServer((request, response) => {
  let requestUrl;
  try {
    requestUrl = new URL(request.url || '/', NODE_ORIGIN);
  } catch {
    sendJson(response, 400, { error: 'invalid_request_url' });
    return;
  }

  if (request.method !== 'GET' && request.method !== 'HEAD') {
    sendJson(response, 405, { error: 'method_not_allowed' });
    return;
  }

  if (requestUrl.pathname === '/health') {
    sendJson(response, 200, {
      service: 'node-url-parser-fixtures',
      status: 'ok',
      node: process.version,
      origin: NODE_ORIGIN,
    });
    return;
  }

  if (requestUrl.pathname === '/') {
    const triple = `http:///${SINK_AUTHORITY}/collect?case=node-triple-slash`;
    const quad = `http:////${SINK_AUTHORITY}/collect?case=node-quad-slash`;
    const links = [
      ['/framework/node/legacy-triple-slash', triple, 'Triple-slash URI exercise'],
      ['/framework/node/whatwg-triple-safe', triple, 'Triple-slash normalization comparison'],
      ['/framework/node/legacy-quad-slash', quad, 'Four-slash URI exercise'],
      ['/framework/node/whatwg-quad-safe', quad, 'Four-slash normalization comparison'],
      ['/framework/node/compare', triple, 'Compare parser outputs (diagnostic only)'],
    ];
    const items = links.map(([path, value, label]) => {
      const href = `${path}?next=${encodeURIComponent(value)}`;
      return `<li><a href="${href}">${label}</a></li>`;
    }).join('');
    sendHtml(response, `<!doctype html><html lang="en"><meta charset="utf-8"><title>Node URL parser lab</title><h1>Node.js URL parser exercises</h1><p>All redirect outcomes are confined to the local Academy sink.</p><ul>${items}</ul></html>`);
    return;
  }

  let value;
  try {
    value = readInput(request.url || '/');
  } catch {
    sendJson(response, 400, { error: 'invalid_input' });
    return;
  }

  switch (requestUrl.pathname) {
    case '/framework/node/legacy-triple-slash':
      legacyRoute(response, value, TRIPLE_PATH);
      return;
    case '/framework/node/legacy-quad-slash':
      legacyRoute(response, value, QUAD_PATH);
      return;
    case '/framework/node/whatwg-triple-safe':
    case '/framework/node/whatwg-quad-safe':
      whatwgRoute(response, value);
      return;
    case '/framework/node/compare':
      sendJson(response, 200, comparison(value));
      return;
    default:
      sendJson(response, 404, { error: 'not_found' });
  }
});

server.listen(PORT, HOST, () => {
  process.stdout.write(`Node URL parser fixtures listening on http://${HOST}:${PORT}\n`);
});

function stop() {
  server.close(() => process.exit(0));
}
process.on('SIGINT', stop);
process.on('SIGTERM', stop);
