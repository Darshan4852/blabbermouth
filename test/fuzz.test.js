'use strict';
// Throws malformed traffic at the proxy: random bytes, mangled HTTP/1.1
// requests, nonsense CONNECT targets, broken TLS handshakes, bad HTTP/2
// frames, requests that stop halfway. The proxy runs inside the user's
// session, so whatever a program sends, it must not crash, hang or leak.
//
// The inputs come from a seeded generator. A failure prints the seed;
// re-run with BLAB_FUZZ_SEED=<seed> to get the same inputs, and
// BLAB_FUZZ_CASES=<n> for a longer run.

const test = require('node:test');
const assert = require('node:assert/strict');
const net = require('node:net');
const tls = require('node:tls');
const { once } = require('node:events');

const { startOrigin, startProxy, tlsTunnel, h1 } = require('./helpers');

const SEED = Number(process.env.BLAB_FUZZ_SEED) || (Date.now() % 1e9);
const CASES = Number(process.env.BLAB_FUZZ_CASES) || 600;

function rng(seed) {
  let a = seed >>> 0;
  const next = () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const int = (n) => Math.floor(next() * n);
  const pick = (list) => list[int(list.length)];
  const bytes = (n) => Buffer.from(Array.from({ length: n }, () => int(256)));
  return { next, int, pick, bytes };
}

function mutate(r, buf) {
  const b = Buffer.from(buf);
  switch (r.int(6)) {
    case 0: // flip some bits
      for (let k = 0; k < 1 + r.int(8); k++) b[r.int(b.length)] ^= 1 << r.int(8);
      return b;
    case 1: // cut it short
      return b.subarray(0, r.int(b.length));
    case 2: { // insert garbage
      const at = r.int(b.length);
      return Buffer.concat([b.subarray(0, at), r.bytes(1 + r.int(64)), b.subarray(at)]);
    }
    case 3: { // repeat a slice many times
      const at = r.int(b.length);
      const slice = b.subarray(at, at + 1 + r.int(16));
      return Buffer.concat([b.subarray(0, at), Buffer.concat(Array(1 + r.int(500)).fill(slice)), b.subarray(at)]);
    }
    case 4: { // drop a slice
      const at = r.int(b.length);
      return Buffer.concat([b.subarray(0, at), b.subarray(at + 1 + r.int(32))]);
    }
    default: // overwrite a byte with a delimiter
      b[r.int(b.length)] = r.pick([0, 10, 13, 32, 58, 0xff]);
      return b;
  }
}

const REQUESTS = [
  'GET http://api.example.test/path?q=1 HTTP/1.1\r\nHost: api.example.test\r\nUser-Agent: x\r\n\r\n',
  'POST http://api.example.test/upload HTTP/1.1\r\nHost: api.example.test\r\nContent-Type: application/json\r\nContent-Length: 27\r\n\r\n{"email":"jane@example.com"}',
  'POST http://api.example.test/chunked HTTP/1.1\r\nHost: api.example.test\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n',
  'GET http://api.example.test/ws HTTP/1.1\r\nHost: api.example.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n',
  'CONNECT api.example.test:443 HTTP/1.1\r\nHost: api.example.test:443\r\n\r\n',
];

const AUTHORITIES = [
  '', ':', ':443', 'host:', 'host:0', 'host:65536', 'host:99999', 'host:-1', 'host:1e3', '[', '[::1', '[::1]:99999',
  'a'.repeat(5000), 'host:443:443', 'höst:443', '%00:443', 'host :443', '*:443', '127.0.0.1:99999', 'localhost:0',
];

// A real ClientHello, captured from Node's own TLS client.
async function captureClientHello(servername) {
  const server = net.createServer();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const got = new Promise((resolve) => server.once('connection', (s) => s.once('data', (d) => { resolve(d); s.destroy(); })));
  const client = tls.connect({ host: '127.0.0.1', port: server.address().port, servername, ALPNProtocols: ['h2', 'http/1.1'] });
  client.on('error', () => {});
  const hello = await got;
  client.destroy();
  server.close();
  return hello;
}

// Write `chunks` to a fresh connection, with small pauses, then wait for the
// proxy to answer or hang up, and close.
async function send(proxyPort, chunks, { waitMs = 150 } = {}) {
  const socket = net.connect(proxyPort, '127.0.0.1');
  socket.on('error', () => {});
  socket.on('data', () => {});
  try {
    await once(socket, 'connect');
  } catch {
    return;
  }
  for (const chunk of chunks) {
    if (socket.destroyed) break;
    socket.write(chunk);
    await new Promise((r) => setTimeout(r, 2));
  }
  await closedOrAfter(socket, waitMs);
  socket.destroy();
}

// Resolves when the socket closes or after `ms`, whichever is first.
function closedOrAfter(socket, ms) {
  return new Promise((resolve) => {
    const timer = setTimeout(resolve, ms);
    socket.once('close', () => {
      clearTimeout(timer);
      resolve();
    });
  });
}

function split(r, buf) {
  if (buf.length < 2 || r.next() < 0.5) return [buf];
  const out = [];
  let at = 0;
  while (at < buf.length) {
    const n = 1 + r.int(Math.max(1, buf.length - at));
    out.push(buf.subarray(at, at + n));
    at += n;
  }
  return out;
}

async function settle(proxy, ms = 8000) {
  const deadline = Date.now() + ms;
  while (Date.now() < deadline && (proxy._open.size || proxy._sockets.size)) await new Promise((r) => setTimeout(r, 50));
}

function watchProcess() {
  const errors = [];
  const onError = (err) => errors.push(err);
  process.on('uncaughtException', onError);
  process.on('unhandledRejection', onError);
  return {
    errors,
    stop() {
      process.removeListener('uncaughtException', onError);
      process.removeListener('unhandledRejection', onError);
    },
  };
}

async function assertHealthy(proxy) {
  // A host the fuzzing has not touched: damaged handshakes rightly teach the
  // proxy to stop intercepting a host.
  const res = await h1(proxy, `https://healthy-${Date.now()}.example.test/echo`, { method: 'POST', body: '{"ok":true}' });
  assert.equal(res.status, 200, 'the proxy still serves ordinary requests');
}

test(`malformed traffic does not crash, hang or leak (seed ${SEED}, ${CASES} cases)`, { timeout: 180000 }, async () => {
  const origin = await startOrigin();
  // The usual test routing sends every port to the local origin; this one
  // passes nonsense ports through, so the proxy's own checks are what is tested.
  const proxy = await startProxy(origin, {
    h2IdleMs: 1000,
    connectOverride: (host, port) => (host.endsWith('example.test') ? { host: '127.0.0.1', port: port === 80 ? origin.plainPort : origin.securePort } : { host: '127.0.0.1', port }),
  });
  const watcher = watchProcess();
  const r = rng(SEED);
  const hello = await captureClientHello('api.example.test');

  const generators = [
    // random bytes
    () => [r.bytes(1 + r.int(2048))],
    // a mangled ordinary request
    () => split(r, mutate(r, Buffer.from(r.pick(REQUESTS)))),
    // a request that stops partway
    () => [Buffer.from(r.pick(REQUESTS)).subarray(0, r.int(80))],
    // huge request line or headers
    () => [Buffer.from(`GET http://api.example.test/${'a'.repeat(r.int(200000))} HTTP/1.1\r\nHost: api.example.test\r\nX: ${'b'.repeat(r.int(100000))}\r\n\r\n`)],
    // many headers
    () => [Buffer.from(`GET http://api.example.test/ HTTP/1.1\r\n${Array.from({ length: 3000 }, (_, k) => `X-${k}: ${k}`).join('\r\n')}\r\n\r\n`)],
    // a nonsense CONNECT target, then something
    () => [Buffer.from(`CONNECT ${r.pick(AUTHORITIES)} HTTP/1.1\r\nHost: x\r\n\r\n`), r.next() < 0.5 ? hello : r.bytes(r.int(300))],
    // CONNECT, then garbage instead of a handshake
    () => [Buffer.from('CONNECT api.example.test:443 HTTP/1.1\r\n\r\n'), Buffer.concat([Buffer.from([0x16, 0x03, r.int(5)]), r.bytes(r.int(600))])],
    // CONNECT, then a damaged ClientHello
    () => [Buffer.from('CONNECT api.example.test:443 HTTP/1.1\r\n\r\n'), ...split(r, mutate(r, hello))],
    // CONNECT, then plain HTTP that goes wrong
    () => [Buffer.from('CONNECT api.example.test:80 HTTP/1.1\r\n\r\n'), mutate(r, Buffer.from(r.pick(REQUESTS)))],
    // absolute-form requests with odd targets
    () => [Buffer.from(`GET ${r.pick(['http://', 'http://:80/', 'http://host:99999/', 'http://[::1/', 'ftp://x/', 'http://a@b@c/', '/relative', '*'])} HTTP/1.1\r\nHost: ${r.pick(AUTHORITIES)}\r\n\r\n`)],
  ];

  // TLS-level cases: a completed handshake followed by bad HTTP/2 or HTTP/1.1.
  const H2_PREFACE = Buffer.from('PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n');
  const h2Frame = (type, flags, stream, payload) => {
    const head = Buffer.alloc(9);
    head.writeUIntBE(payload.length, 0, 3);
    head[3] = type;
    head[4] = flags;
    head.writeUInt32BE(stream >>> 0, 5);
    return Buffer.concat([head, payload]);
  };
  const sentTo = new Map(); // debugging: what each TLS case sent
  const tlsCase = async () => {
    const h2 = r.next() < 0.6;
    let secure;
    let host;
    try {
      // Its own host name: a client that hangs up straight after the handshake
      // looks like one that refuses our certificate, and the proxy learns that
      // per host. The health check at the end uses api.example.test.
      host = `fuzz-${r.int(1e6)}.example.test`;
      secure = await tlsTunnel(proxy, host, 443, { alpn: [h2 ? 'h2' : 'http/1.1'] });
    } catch {
      return;
    }
    secure.on('error', () => {});
    secure.on('data', () => {});
    if (h2) {
      const frames = [H2_PREFACE, h2Frame(4, 0, 0, Buffer.alloc(0))];
      for (let k = 0; k < 1 + r.int(6); k++) frames.push(h2Frame(r.int(12), r.int(256), r.pick([0, 1, 3, 2 ** 31 - 1, r.int(2 ** 32)]), r.bytes(r.int(200))));
      const payload = Buffer.concat(r.next() < 0.3 ? [mutate(r, Buffer.concat(frames))] : frames);
      sentTo.set(host, payload.toString('hex'));
      secure.write(payload);
    } else {
      const payload = mutate(r, Buffer.from(r.pick(REQUESTS.slice(0, 4)).replace('http://api.example.test', '')));
      sentTo.set(host, 'h1:' + JSON.stringify(payload.toString('latin1')));
      secure.write(payload);
    }
    await closedOrAfter(secure, 150);
    secure.destroy();
  };

  const queue = Array.from({ length: CASES }, (_, k) => k);
  const worker = async () => {
    while (queue.length) {
      queue.pop();
      if (r.next() < 0.15) await tlsCase();
      else await send(proxy.port, r.pick(generators)());
    }
  };
  try {
    await Promise.all(Array.from({ length: 16 }, worker));
    await settle(proxy);
    assert.deepEqual(watcher.errors.map((e) => e.stack || String(e)), [], `no uncaught errors (seed ${SEED})`);
    assert.equal(proxy.internalErrors, 0, `no handler failed (seed ${SEED})`);
    if (process.env.BLAB_FUZZ_DEBUG) for (const rec of proxy._open) console.error(JSON.stringify({ ...rec, client: undefined }).slice(0, 400));
    assert.equal(proxy._open.size, 0, `every exchange was finished (seed ${SEED})`);
    if (process.env.BLAB_FUZZ_DEBUG) for (const so of proxy._sockets) console.error('SOCK', JSON.stringify({ local: so.localPort, remote: so.remotePort, proxy: proxy.port, origin: [origin.plainPort, origin.securePort], destroyed: so.destroyed, state: so.readyState, tls: !!so.encrypted, blab: so.blab && { host: so.blab.host, sent: sentTo.get(so.blab.host) }, readableEnded: so.readableEnded, writableEnded: so.writableEnded, pending: so.pending, connecting: so.connecting, parser: !!so.parser, timeout: so.timeout }));
    assert.equal(proxy._sockets.size, 0, `no sockets left open (seed ${SEED})`);
    assert.equal(proxy._liveUpstreams.size, 0, `no upstream connections left open (seed ${SEED})`);
    await assertHealthy(proxy);
  } finally {
    watcher.stop();
    await proxy.close();
    await origin.close();
  }
});

test('connections that stall halfway are let go when the client goes away', async () => {
  const origin = await startOrigin();
  const proxy = await startProxy(origin);
  const sockets = [];
  try {
    for (let k = 0; k < 50; k++) {
      const s = net.connect(proxy.port, '127.0.0.1');
      s.on('error', () => {});
      await once(s, 'connect');
      s.write(k % 2 ? 'GET http://api.example.test/ HTTP/1.1\r\nHost: api' : 'CONNECT api.example.test:443 HTTP/1.1\r\n\r\n\x16\x03\x01\x02\x00\x01');
      sockets.push(s);
    }
    await new Promise((r) => setTimeout(r, 100));
    await assertHealthy(proxy);
    for (const s of sockets) s.destroy();
    await settle(proxy);
    assert.equal(proxy._sockets.size, 0);
    assert.equal(proxy._open.size, 0);
  } finally {
    for (const s of sockets) s.destroy();
    await proxy.close();
    await origin.close();
  }
});
