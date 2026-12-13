'use strict';
// Behind a proxy that is the only way out (a corporate network, CI, a
// sandbox), blabbermouth has to reach servers through that proxy.

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const net = require('node:net');
const { once } = require('node:events');

const { startOrigin, startProxy, waitForRecords, connectTunnel, h1, h2 } = require('./helpers');
const { parseProxyUrl, parseNoProxy, bypasses, upstreamFromEnv, proxyFor } = require('../src/upstream');
const { buildChildEnv } = require('../src/env');
const { summarize, renderTerminal } = require('../src/report');
const { encodeFrame, WsFrameReader } = require('../src/ws');

test('proxy URLs: scheme optional, credentials kept out of what is printed', () => {
  assert.deepEqual(parseProxyUrl('http://proxy.corp:3128'), { host: 'proxy.corp', port: 3128, auth: null, shown: 'http://proxy.corp:3128' });
  assert.equal(parseProxyUrl('proxy.corp:8080').port, 8080);
  assert.equal(parseProxyUrl('http://proxy.corp').port, 80);
  const withAuth = parseProxyUrl('http://jane%40corp:p%3Ass@proxy.corp:3128');
  assert.equal(withAuth.auth, `Basic ${Buffer.from('jane@corp:p:ss').toString('base64')}`);
  assert.equal(withAuth.shown, 'http://proxy.corp:3128');
  assert.match(parseProxyUrl('socks5://127.0.0.1:1080').error, /socks5:\/\/ proxies are not supported/);
  assert.equal(parseProxyUrl(''), null);
});

test('NO_PROXY is read the way curl reads it', () => {
  const rules = parseNoProxy('localhost, .internal.corp,*.svc.local example.com,10.0.0.0/8,192.168.1.7,api.test:8443');
  assert.ok(bypasses(rules, 'localhost', 443));
  assert.ok(bypasses(rules, 'git.internal.corp', 443));
  assert.ok(bypasses(rules, 'internal.corp', 443));
  assert.ok(bypasses(rules, 'a.b.svc.local', 443));
  assert.ok(bypasses(rules, 'example.com', 443));
  assert.ok(bypasses(rules, 'www.example.com', 443));
  assert.ok(!bypasses(rules, 'notexample.com', 443));
  assert.ok(bypasses(rules, '10.20.30.40', 443));
  assert.ok(!bypasses(rules, '11.0.0.1', 443));
  assert.ok(bypasses(rules, '192.168.1.7', 443));
  assert.ok(bypasses(rules, 'api.test', 8443));
  assert.ok(!bypasses(rules, 'api.test', 443));
  assert.ok(bypasses(parseNoProxy('*'), 'anything.example', 443));
  assert.ok(!bypasses(parseNoProxy(''), 'anything.example', 443));
});

test('the upstream proxy comes from the environment blabbermouth was started with', () => {
  assert.equal(upstreamFromEnv({}), null);
  const up = upstreamFromEnv({ https_proxy: 'http://s.corp:1', HTTP_PROXY: 'http://p.corp:2', NO_PROXY: '.corp.example' });
  assert.equal(up.https.host, 's.corp');
  assert.equal(up.http.host, 'p.corp');
  assert.equal(proxyFor(up, 'api.example.com', 443, 'https').host, 's.corp');
  assert.equal(proxyFor(up, 'api.example.com', 80, 'http').host, 'p.corp');
  assert.equal(proxyFor(up, 'git.corp.example', 443), null, 'NO_PROXY is honoured');
  assert.equal(proxyFor(up, '127.0.0.1', 443), null, 'this machine is always reached directly');
  assert.equal(upstreamFromEnv({ ALL_PROXY: 'http://all.corp:3' }).https.host, 'all.corp');
  assert.equal(upstreamFromEnv({ HTTPS_PROXY: 'http://s.corp:1' }, false), null, '--no-upstream-proxy');
  const flag = upstreamFromEnv({ HTTPS_PROXY: 'http://s.corp:1', NO_PROXY: '*' }, 'http://flag.corp:9');
  assert.equal(proxyFor(flag, 'x.example', 443).host, 'flag.corp', '--upstream-proxy wins, and is used for every host');
  assert.deepEqual(upstreamFromEnv({ HTTPS_PROXY: 'socks5://127.0.0.1:1080' }).errors, ['socks5:// proxies are not supported (only http://)']);
});

test('the watched command cannot route around blabbermouth through a tool-specific proxy setting', () => {
  const env = buildChildEnv(
    {
      HTTPS_PROXY: 'http://corp:3128',
      npm_config_https_proxy: 'http://corp:3128',
      npm_config_proxy: 'http://corp:3128',
      npm_config_noproxy: 'registry.npmjs.org',
      YARN_HTTPS_PROXY: 'http://corp:3128',
      GLOBAL_AGENT_HTTPS_PROXY: 'http://corp:3128',
      GLOBAL_AGENT_NO_PROXY: '*',
      NO_PROXY: 'registry.npmjs.org',
    },
    { proxyUrl: 'http://127.0.0.1:5555', caPath: '/tmp/ca.pem', bundlePath: '/tmp/bundle.pem' },
  );
  for (const name of ['HTTPS_PROXY', 'npm_config_https_proxy', 'npm_config_proxy', 'YARN_HTTPS_PROXY', 'GLOBAL_AGENT_HTTPS_PROXY', 'GLOBAL_AGENT_HTTP_PROXY']) {
    assert.equal(env[name], 'http://127.0.0.1:5555', name);
  }
  for (const name of ['NO_PROXY', 'no_proxy', 'npm_config_noproxy', 'GLOBAL_AGENT_NO_PROXY']) assert.equal(env[name], 'localhost,127.0.0.1,::1', name);
  assert.equal(env.npm_config_cafile, '/tmp/bundle.pem');
});

// --- through a real (local) upstream proxy -----------------------------------

let origin;
test.before(async () => {
  origin = await startOrigin();
});
test.after(async () => {
  await origin.close();
});

// A stand-in for a corporate proxy: CONNECT and absolute-form HTTP, every
// host answered by the local origin. It can refuse hosts and ask for a
// password.
async function startCorporateProxy({ refuse = [], password = null } = {}) {
  const seen = [];
  const sockets = new Set();
  const authorized = (req) => !password || req.headers['proxy-authorization'] === `Basic ${Buffer.from(password).toString('base64')}`;
  const server = http.createServer((req, res) => {
    seen.push({ method: req.method, url: req.url, auth: req.headers['proxy-authorization'] || null });
    if (!authorized(req)) {
      res.writeHead(407, { 'proxy-authenticate': 'Basic realm="corp"' });
      return res.end();
    }
    const u = new URL(req.url);
    const forward = http.request({ host: '127.0.0.1', port: origin.plainPort, method: req.method, path: u.pathname + u.search, headers: req.headers }, (up) => {
      res.writeHead(up.statusCode, up.headers);
      up.pipe(res);
    });
    req.pipe(forward);
    return undefined;
  });
  server.on('connect', (req, socket, head) => {
    seen.push({ method: 'CONNECT', url: req.url, auth: req.headers['proxy-authorization'] || null });
    socket.on('error', () => {});
    const host = req.url.replace(/:\d+$/, '');
    if (!authorized(req)) return socket.end('HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm="corp"\r\n\r\n');
    if (refuse.includes(host)) return socket.end('HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n');
    const port = req.url.endsWith(':80') ? origin.plainPort : host.endsWith('h1only.test') ? origin.h1onlyPort : origin.securePort;
    const upstream = net.connect(port, '127.0.0.1', () => {
      socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head.length) upstream.write(head);
      socket.pipe(upstream);
      upstream.pipe(socket);
    });
    upstream.on('error', () => socket.destroy());
    socket.on('close', () => upstream.destroy());
    return undefined;
  });
  server.on('connection', (s) => {
    sockets.add(s);
    s.on('close', () => sockets.delete(s));
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return {
    seen,
    url: `http://${password ? `${password}@` : ''}127.0.0.1:${server.address().port}`,
    close() {
      for (const s of sockets) s.destroy();
      return new Promise((r) => server.close(() => r()));
    },
  };
}

async function behindCorporateProxy(corporateOptions, fn, env = {}) {
  const corporate = await startCorporateProxy(corporateOptions);
  const upstream = upstreamFromEnv({ HTTPS_PROXY: corporate.url, HTTP_PROXY: corporate.url, ...env });
  // No connectOverride: the corporate proxy is the only way to the origin.
  const proxy = await startProxy(origin, { connectOverride: null, upstream });
  try {
    await fn(proxy, corporate);
  } finally {
    await proxy.close();
    await corporate.close();
  }
}

test('HTTPS over HTTP/1.1 and HTTP/2 goes out through the upstream proxy', async () => {
  await behindCorporateProxy({}, async (proxy, corporate) => {
    const one = await h1(proxy, 'https://api.example.test/echo?via=h1', { headers: { 'user-agent': 'jane.doe@example.com' } });
    assert.equal(one.status, 200);
    assert.equal(one.json().url, '/echo?via=h1');
    const two = await h2(proxy, 'https://h2.example.test/echo?via=h2');
    assert.equal(two.status, 200);
    assert.equal(two.json().httpVersion, '2.0');
    const fallback = await h2(proxy, 'https://old.h1only.test/echo');
    assert.equal(fallback.status, 200, 'an HTTP/1.1-only origin behind the proxy still works over HTTP/2 from the client');

    const records = await waitForRecords(proxy, 3);
    assert.ok(records.every((r) => r.status === 200 && !r.error));
    assert.deepEqual(records[0].findings.map((f) => f.label), ['your git email'], 'and is still inspected');
    const connects = corporate.seen.filter((s) => s.method === 'CONNECT').map((s) => s.url);
    assert.ok(connects.includes('api.example.test:443'));
    assert.ok(connects.includes('h2.example.test:443'));
    assert.ok(connects.includes('old.h1only.test:443'));
  });
});

test('plain HTTP is sent to the upstream proxy in absolute form', async () => {
  await behindCorporateProxy({}, async (proxy, corporate) => {
    const res = await h1(proxy, 'http://plain.example.test/echo?x=1');
    assert.equal(res.status, 200);
    assert.equal(res.json().url, '/echo?x=1');
    assert.ok(corporate.seen.some((s) => s.method === 'GET' && s.url === 'http://plain.example.test/echo?x=1'));
  });
});

test('tunnels and WebSockets go out through the upstream proxy', async () => {
  await behindCorporateProxy({}, async (proxy, corporate) => {
    proxy.passthrough.push('pinned.example.test');
    const { socket } = await connectTunnel(proxy, 'pinned.example.test', 443);
    const tls = require('node:tls');
    const secure = tls.connect({ socket, servername: 'pinned.example.test', ca: origin.caPem });
    await once(secure, 'secureConnect');
    secure.end('GET /echo HTTP/1.1\r\nHost: pinned.example.test\r\nConnection: close\r\n\r\n');
    const answer = (await require('./helpers').readAll(secure)).toString();
    assert.match(answer, /^HTTP\/1\.1 200/);
    const [tunnel] = await waitForRecords(proxy, 1, (r) => r.protocol === 'tunnel');
    assert.equal(tunnel.error, undefined);
    assert.ok(tunnel.resBytes > 0);

    const ws = net.connect(proxy.port, '127.0.0.1');
    await once(ws, 'connect');
    ws.write(
      'GET http://ws.example.test/socket HTTP/1.1\r\nHost: ws.example.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
        'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n',
    );
    let echoed = null;
    let buffered = Buffer.alloc(0);
    const reader = new WsFrameReader((m) => {
      echoed = m.toString();
    });
    ws.on('data', (chunk) => {
      if (buffered !== null) {
        buffered = Buffer.concat([buffered, chunk]);
        const end = buffered.indexOf('\r\n\r\n');
        if (end === -1) return;
        const rest = buffered.subarray(end + 4);
        buffered = null;
        ws.write(encodeFrame('hello jane.doe@example.com'));
        if (rest.length) reader.push(rest);
      } else {
        reader.push(chunk);
      }
    });
    const deadline = Date.now() + 3000;
    while (echoed === null && Date.now() < deadline) await new Promise((r) => setTimeout(r, 20));
    ws.destroy();
    assert.equal(echoed, 'hello jane.doe@example.com');
    const [record] = await waitForRecords(proxy, 1, (r) => r.protocol === 'ws');
    assert.equal(record.status, 101);
    assert.ok(record.findings.some((f) => f.label === 'your git email' && f.where === 'ws'));
    assert.ok(corporate.seen.some((s) => s.method === 'CONNECT' && s.url === 'ws.example.test:80'));
  });
});

test('credentials in the proxy URL are sent to the upstream proxy', async () => {
  await behindCorporateProxy({ password: 'jane:s3cret' }, async (proxy, corporate) => {
    assert.equal((await h1(proxy, 'https://api.example.test/echo')).status, 200);
    assert.equal((await h1(proxy, 'http://plain.example.test/echo')).status, 200);
    assert.ok(corporate.seen.every((s) => s.auth === `Basic ${Buffer.from('jane:s3cret').toString('base64')}`));
  });
});

test('when the upstream proxy says no, the report says why', async () => {
  await behindCorporateProxy({ refuse: ['blocked.example.test'] }, async (proxy) => {
    const res = await h1(proxy, 'https://blocked.example.test/echo');
    assert.equal(res.status, 502);
    assert.match(res.text, /the upstream proxy http:\/\/127\.0\.0\.1:\d+ answered 403 Forbidden/);
    const [record] = await waitForRecords(proxy);
    assert.equal(record.unreachable, true);

    const summary = summarize([record], { upstreamProxy: 'http://127.0.0.1:3128' });
    assert.deepEqual(summary.unreachable.map((u) => u.host), ['blocked.example.test']);
    assert.match(summary.verdictDetail, /1 request never reached its server/);
    const text = renderTerminal(summary);
    assert.match(text, /blabbermouth could not reach 1 server, so that request failed:/);
    assert.match(text, /blocked\.example\.test\s+the upstream proxy .* answered 403 Forbidden/);
  });
  await behindCorporateProxy({ password: 'jane:right' }, async (proxy) => {
    const upstream = upstreamFromEnv({ HTTPS_PROXY: proxy.upstream.https.shown });
    proxy.upstream = upstream; // the same proxy, without the password
    const res = await h1(proxy, 'https://api.example.test/echo');
    assert.equal(res.status, 502);
    assert.match(res.text, /wants a user name and password/);
  });
});

test('a server that cannot be reached directly gets a hint about proxies', () => {
  const record = { host: 'api.example.com', port: 443, protocol: 'https', method: 'GET', path: '/', category: 'other', inspected: true, findings: [], ids: [], reqBytes: 0, resBytes: 0, status: 502, error: 'ENOTFOUND', unreachable: true, t0: Date.now(), dur: 1 };
  const text = renderTerminal(summarize([record]));
  assert.match(text, /api\.example\.com\s+ENOTFOUND/);
  assert.match(text, /set HTTPS_PROXY or use --upstream-proxy/);
  const cert = renderTerminal(summarize([{ ...record, error: 'SELF_SIGNED_CERT_IN_CHAIN' }]));
  assert.match(cert, /NODE_EXTRA_CA_CERTS or SSL_CERT_FILE/);
  assert.doesNotMatch(renderTerminal(summarize([record], { upstreamProxy: 'http://corp:3128' })), /set HTTPS_PROXY/);
});
