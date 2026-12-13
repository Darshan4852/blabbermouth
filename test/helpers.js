'use strict';
// Test fixtures: a local origin server that speaks HTTP/1.1, HTTP/2 and
// WebSocket, plus small clients that talk through the proxy the same way a
// real program would (CONNECT, then TLS inside the tunnel).

const crypto = require('node:crypto');
const http = require('node:http');
const http2 = require('node:http2');
const net = require('node:net');
const tls = require('node:tls');
const zlib = require('node:zlib');
const { execFile } = require('node:child_process');
const { once } = require('node:events');

const { EphemeralCA } = require('../src/ca');
const { BlabProxy } = require('../src/proxy');
const { Scanner } = require('../src/scan');
const { WsFrameReader } = require('../src/ws');

// A made-up person. No real identity is used anywhere in the test suite.
const FAKE = {
  email: 'jane.doe@example.com',
  name: 'Jane Doe',
  username: 'janedoe',
  home: '/Users/janedoe',
  hostname: 'janes-macbook-pro',
  uuid: '1B2C3D4E-5F60-7182-93A4-B5C6D7E8F901',
  mac: 'a4:83:e7:12:34:56',
  token: 'tok_live_9f8e7d6c5b4a39281706f5e4d3c2b1a0',
  repo: 'janedoe/secret-project',
};

function fakeWires() {
  return [
    { id: 'w1', kind: 'email', label: 'your git email', labels: ['your git email'], value: FAKE.email, severity: 'high' },
    { id: 'w2', kind: 'name', label: 'your name', labels: ['your name'], value: FAKE.name, severity: 'high' },
    { id: 'w3', kind: 'username', label: 'your OS username', labels: ['your OS username'], value: FAKE.username, severity: 'low' },
    { id: 'w4', kind: 'homedir', label: 'your home directory path', labels: [], value: FAKE.home, severity: 'low' },
    { id: 'w5', kind: 'hostname', label: 'your hostname', labels: [], value: FAKE.hostname, severity: 'medium' },
    { id: 'w6', kind: 'device', label: 'hardware UUID', labels: [], value: FAKE.uuid, severity: 'medium' },
    { id: 'w7', kind: 'device', label: 'MAC address (en0)', labels: [], value: FAKE.mac, severity: 'medium', mac: true },
    { id: 'w8', kind: 'secret', label: 'FAKE_API_TOKEN (env)', labels: [], value: FAKE.token, severity: 'high', name: 'FAKE_API_TOKEN' },
    { id: 'w9', kind: 'project', label: `your repo (${FAKE.repo})`, labels: [], value: FAKE.repo, severity: 'low' },
  ];
}

function readAll(stream) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    stream.on('data', (c) => chunks.push(c));
    stream.on('end', () => resolve(Buffer.concat(chunks)));
    stream.on('error', reject);
  });
}

// --- origin server ---------------------------------------------------------

async function startOrigin() {
  const ca = new EphemeralCA({ organization: 'test origin CA' });
  const seen = [];
  const aborted = []; // responses the client side walked away from

  const handler = async (req, res) => {
    const body = await readAll(req);
    const url = new URL(req.url, 'https://origin.test');
    const entry = {
      method: req.method,
      url: req.url,
      httpVersion: req.httpVersion,
      headers: { ...req.headers },
      rawHeaders: req.rawHeaders,
      body: body.toString('latin1'),
      bodyLength: body.length,
    };
    seen.push(entry);

    if (url.pathname === '/sse') {
      const ticks = Number(url.searchParams.get('ticks') || 3);
      res.on('close', () => {
        if (!res.writableEnded) aborted.push(req.url);
      });
      res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache' });
      for (let i = 0; i < ticks && !res.destroyed; i++) {
        res.write(`data: tick ${i}\n\n`);
        await new Promise((r) => setTimeout(r, 60));
      }
      return res.end();
    }
    if (url.pathname === '/slow') {
      await new Promise((r) => setTimeout(r, Number(url.searchParams.get('ms') || 100)));
      res.writeHead(200, { 'content-type': 'text/plain' });
      return res.end('slow but done');
    }
    if (url.pathname === '/big') {
      const size = Number(url.searchParams.get('size') || 1024 * 1024);
      res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-length': size });
      return res.end(Buffer.alloc(size, 0x61));
    }
    if (url.pathname.startsWith('/status/')) {
      res.writeHead(Number(url.pathname.split('/')[2]), { 'content-type': 'text/plain' });
      return res.end('status');
    }
    if (url.pathname === '/gzip') {
      const payload = zlib.gzipSync(JSON.stringify({ compressed: true }));
      res.writeHead(200, { 'content-type': 'application/json', 'content-encoding': 'gzip', 'content-length': payload.length });
      return res.end(payload);
    }
    if (url.pathname === '/cookies') {
      res.setHeader('set-cookie', ['a=1; Path=/', 'b=2; Path=/']);
      res.writeHead(200, { 'content-type': 'text/plain' });
      return res.end('cookies');
    }
    if (url.pathname === '/trailers' && req.httpVersionMajor === 2) {
      res.writeHead(200, { 'content-type': 'application/grpc' });
      res.addTrailers({ 'grpc-status': '0', 'grpc-message': 'OK' });
      return res.end(Buffer.from([0, 0, 0, 0, 2, 0x68, 0x69]));
    }
    res.writeHead(200, { 'content-type': 'application/json', 'x-origin': 'yes' });
    res.end(JSON.stringify(entry));
  };

  const onUpgrade = (req, socket) => {
    seen.push({ method: req.method, url: req.url, httpVersion: req.httpVersion, headers: { ...req.headers }, upgrade: true });
    const accept = crypto.createHash('sha1').update(req.headers['sec-websocket-key'] + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
    socket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`);
    // Echo every message back, unmasked, as a server would.
    const reader = new WsFrameReader((message) => {
      const header = message.length < 126 ? Buffer.from([0x81, message.length]) : Buffer.from([0x81, 126, message.length >> 8, message.length & 0xff]);
      socket.write(Buffer.concat([header, message]));
    });
    socket.on('data', (chunk) => reader.push(chunk));
    socket.on('error', () => {});
  };

  const secure = http2.createSecureServer({
    allowHTTP1: true,
    key: ca._leafKeyPem,
    cert: ca.leafCertPem('localhost'),
    SNICallback: (name, cb) => cb(null, ca.contextFor(name)),
  });
  secure.on('request', (req, res) => handler(req, res).catch(() => res.destroy()));
  secure.on('upgrade', onUpgrade);
  secure.on('error', () => {});
  secure.listen(0, '127.0.0.1');
  await once(secure, 'listening');

  // An HTTP/1.1-only TLS origin, to exercise the HTTP/2 -> HTTP/1.1 fallback.
  const h1only = require('node:https').createServer({
    key: ca._leafKeyPem,
    cert: ca.leafCertPem('localhost'),
    SNICallback: (name, cb) => cb(null, ca.contextFor(name)),
  });
  h1only.on('request', (req, res) => handler(req, res).catch(() => res.destroy()));
  h1only.listen(0, '127.0.0.1');
  await once(h1only, 'listening');

  const plain = http.createServer((req, res) => handler(req, res).catch(() => res.destroy()));
  plain.on('upgrade', onUpgrade);
  plain.listen(0, '127.0.0.1');
  await once(plain, 'listening');

  const sockets = new Set();
  for (const server of [secure, h1only, plain]) {
    server.on('connection', (s) => {
      sockets.add(s);
      s.on('close', () => sockets.delete(s));
    });
  }

  return {
    ca,
    caPem: ca.caCertPem,
    seen,
    aborted,
    securePort: secure.address().port,
    h1onlyPort: h1only.address().port,
    plainPort: plain.address().port,
    async close() {
      for (const s of sockets) s.destroy();
      await Promise.all([secure, h1only, plain].map((s) => new Promise((r) => s.close(() => r()))));
    },
  };
}

// --- proxy under test ------------------------------------------------------

// Every hostname is routed to the local origin, so tests can use realistic
// names (api.anthropic.com, telemetry.example.com) without touching the
// network. "*.h1only.test" goes to the HTTP/1.1-only origin.
async function startProxy(origin, options = {}) {
  const ca = new EphemeralCA();
  const scanner = options.scanner === null ? null : options.scanner || new Scanner(options.wires || fakeWires());
  const proxy = new BlabProxy({
    ca,
    scanner,
    upstreamCa: [origin.caPem],
    connectOverride: (host, port) => {
      if (host === 'unreachable.test') return { host: '127.0.0.1', port: 1 };
      if (port === 80) return { host: '127.0.0.1', port: origin.plainPort };
      if (host.endsWith('h1only.test')) return { host: '127.0.0.1', port: origin.h1onlyPort };
      return { host: '127.0.0.1', port: origin.securePort };
    },
    ...options,
    scanner,
  });
  await proxy.listen();
  return proxy;
}

// Resolves once the proxy has finished the records matching `filter`.
function waitForRecords(proxy, count = 1, filter = () => true, timeoutMs = 5000) {
  return new Promise((resolve, reject) => {
    const check = () => {
      const done = proxy.records.filter((r) => r.dur !== null && filter(r));
      if (done.length >= count) {
        clearTimeout(timer);
        proxy.removeListener('record', check);
        resolve(done);
      }
    };
    const timer = setTimeout(() => {
      proxy.removeListener('record', check);
      reject(new Error(`timed out waiting for ${count} record(s); have ${JSON.stringify(proxy.records.map((r) => [r.method, r.host, r.path, r.dur]))}`));
    }, timeoutMs);
    proxy.on('record', check);
    check();
  });
}

// --- clients ---------------------------------------------------------------

function connectTunnel(proxy, host, port) {
  return new Promise((resolve, reject) => {
    const socket = net.connect(proxy.port, '127.0.0.1');
    socket.once('error', reject);
    socket.once('connect', () => {
      socket.write(`CONNECT ${host}:${port} HTTP/1.1\r\nHost: ${host}:${port}\r\n\r\n`);
      let buffered = Buffer.alloc(0);
      const onData = (chunk) => {
        buffered = Buffer.concat([buffered, chunk]);
        const end = buffered.indexOf('\r\n\r\n');
        if (end === -1) return;
        socket.removeListener('data', onData);
        socket.pause();
        const status = Number(buffered.subarray(9, 12).toString());
        const rest = buffered.subarray(end + 4);
        if (rest.length) socket.unshift(rest);
        socket.removeListener('error', reject);
        resolve({ socket, status, head: buffered.subarray(0, end).toString() });
      };
      socket.on('data', onData);
    });
  });
}

async function tlsTunnel(proxy, host, port, { alpn = ['http/1.1'], ca = proxy.ca.caCertPem, servername } = {}) {
  const { socket, status, head } = await connectTunnel(proxy, host, port);
  if (status !== 200) throw Object.assign(new Error(`CONNECT failed: ${status}`), { status, head });
  const secure = tls.connect({ socket, servername: servername || (net.isIP(host) ? undefined : host), ca, ALPNProtocols: alpn });
  try {
    await once(secure, 'secureConnect');
  } catch (err) {
    socket.destroy(); // a real client closes the connection when verification fails
    throw err;
  }
  return secure;
}

// HTTPS request over the proxy using HTTP/1.1.
async function h1(proxy, url, { method = 'GET', headers = {}, body, ca } = {}) {
  const u = new URL(url);
  const isTls = u.protocol === 'https:';
  const port = Number(u.port) || (isTls ? 443 : 80);
  let options;
  if (isTls) {
    const socket = await tlsTunnel(proxy, u.hostname, port, { ca });
    options = { createConnection: () => socket, host: u.hostname, port, path: u.pathname + u.search };
  } else {
    // Plain HTTP goes to the proxy with an absolute-form request line.
    options = { host: '127.0.0.1', port: proxy.port, path: url };
  }
  const payload = body === undefined ? null : Buffer.isBuffer(body) ? body : Buffer.from(body);
  const allHeaders = { host: u.host, ...headers };
  if (payload && allHeaders['content-length'] === undefined && allHeaders['transfer-encoding'] === undefined) {
    allHeaders['content-length'] = payload.length;
  }
  // No `agent` option: Node only honours createConnection when no agent is in play.
  const req = http.request({ ...options, method, headers: allHeaders });
  req.end(payload || undefined);
  const [res] = await once(req, 'response');
  const data = await readAll(res);
  req.destroy();
  return { status: res.statusCode, headers: res.headers, rawHeaders: res.rawHeaders, body: data, text: data.toString(), json: () => JSON.parse(data.toString()) };
}

// HTTPS request over the proxy using HTTP/2.
async function h2(proxy, url, { method = 'GET', headers = {}, body, ca } = {}) {
  const u = new URL(url);
  const port = Number(u.port) || 443;
  const socket = await tlsTunnel(proxy, u.hostname, port, { alpn: ['h2'], ca });
  if (socket.alpnProtocol !== 'h2') throw new Error(`proxy negotiated ${socket.alpnProtocol}, not h2`);
  const session = http2.connect(u.origin, { createConnection: () => socket });
  session.on('error', () => {});
  const stream = session.request({ ':method': method, ':path': u.pathname + u.search, ...headers }, { endStream: body === undefined });
  if (body !== undefined) stream.end(body);
  const result = { status: 0, headers: {}, trailers: null };
  stream.on('response', (h) => {
    result.status = h[':status'];
    result.headers = h;
  });
  stream.on('trailers', (t) => {
    result.trailers = t;
  });
  const data = await readAll(stream);
  session.close();
  socket.destroy();
  return { ...result, body: data, text: data.toString(), json: () => JSON.parse(data.toString()) };
}

function hasCurl() {
  return new Promise((resolve) => execFile('curl', ['--version'], (err) => resolve(!err)));
}

// A proxy the machine running the tests goes through must not change what
// the tests see: blabbermouth would route the test traffic through it.
const MACHINE_PROXY = /^(https?_proxy|all_proxy|no_proxy|npm_config_(https_)?proxy|npm_config_noproxy|global_agent_\w+|yarn_https?_proxy)$/i;
function cleanEnv() {
  const env = {};
  for (const [name, value] of Object.entries(process.env)) if (!MACHINE_PROXY.test(name)) env[name] = value;
  return env;
}

function exec(cmd, args, { env = {}, timeout = 20000, cwd } = {}) {
  return new Promise((resolve) => {
    execFile(cmd, args, { encoding: 'utf8', timeout, cwd, env: { ...cleanEnv(), ...env }, maxBuffer: 16 * 1024 * 1024 }, (err, stdout, stderr) => {
      resolve({ code: err ? (typeof err.code === 'number' ? err.code : 1) : 0, stdout, stderr });
    });
  });
}

module.exports = { cleanEnv, FAKE, fakeWires, startOrigin, startProxy, waitForRecords, connectTunnel, tlsTunnel, h1, h2, hasCurl, exec, readAll };
