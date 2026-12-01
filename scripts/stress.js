#!/usr/bin/env node
'use strict';
// Stress and soak harness. Development tool, not part of the package.
//
// Drives the proxy with a local origin (no real network) through the kinds
// of traffic a long agent session produces, and reports throughput, errors,
// event-loop stalls and memory growth.
//
//   node --expose-gc scripts/stress.js              # default sizes
//   node --expose-gc scripts/stress.js --scale 5    # five times as much

const fs = require('node:fs');
const http = require('node:http');
const http2 = require('node:http2');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { fork } = require('node:child_process');
const { performance } = require('node:perf_hooks');
const { once } = require('node:events');
const { FAKE, startOrigin, tlsTunnel, connectTunnel, readAll } = require('../test/helpers');
const { encodeFrame } = require('../src/ws');

const scaleArg = process.argv.indexOf('--scale');
const SCALE = scaleArg === -1 ? 1 : Number(process.argv[scaleArg + 1]) || 1;
const n = (count) => Math.max(1, Math.round(count * SCALE));

const mb = (bytes) => `${(bytes / 1048576).toFixed(1)} MB`;

// A keep-alive HTTP/1.1 agent whose connections go through the proxy.
function tunnelAgent(proxy, host, maxSockets) {
  const agent = new http.Agent({ keepAlive: true, maxSockets });
  agent.createConnection = (options, callback) => {
    tlsTunnel(proxy, host, 443).then((socket) => callback(null, socket), callback);
  };
  return agent;
}

function request(agent, host, path, { method = 'GET', headers = {}, body } = {}) {
  return new Promise((resolve) => {
    const req = http.request({ agent, host, path, method, headers: { host, ...headers } }, (res) => {
      let size = 0;
      res.on('data', (c) => (size += c.length));
      res.on('end', () => resolve({ status: res.statusCode, size }));
      res.on('error', () => resolve({ status: 0, size }));
    });
    req.on('error', () => resolve({ status: 0, size: 0 }));
    req.end(body);
  });
}

// Run `total` jobs with at most `concurrency` in flight.
async function pool(total, concurrency, job) {
  let next = 0;
  let failed = 0;
  await Promise.all(
    Array.from({ length: Math.min(concurrency, total) }, async () => {
      while (next < total) {
        const i = next++;
        try {
          if ((await job(i)) === false) failed++;
        } catch {
          failed++;
        }
      }
    }),
  );
  return failed;
}

// A request body shaped like an agent's call to an LLM API: a long system
// prompt, many messages, paths everywhere.
function llmBody(bytes) {
  const messages = [];
  let size = 0;
  let i = 0;
  while (size < bytes) {
    const text = `Tool result ${i}: listing of ${FAKE.home}/projects/app/src\n` + crypto.randomBytes(1500).toString('base64');
    messages.push({ role: i % 2 ? 'assistant' : 'user', content: [{ type: 'text', text }] });
    size += text.length + 60;
    i++;
  }
  return JSON.stringify({ model: 'claude-sonnet-5-5', system: [{ type: 'text', text: `You are helping ${FAKE.name} <${FAKE.email}>.` }], messages, stream: true });
}

async function main() {
  const origin = await startOrigin();
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'blab-stress-'));
  const originCa = path.join(tmp, 'origin-ca.pem');
  fs.writeFileSync(originCa, origin.caPem);

  // The proxy runs in its own process, so what is measured is the proxy.
  const child = fork(path.join(__dirname, 'stress-proxy.js'), [origin.securePort, origin.h1onlyPort, origin.plainPort, originCa], { execArgv: ['--expose-gc'] });
  const [ready] = await once(child, 'message');
  const proxy = { port: ready.port, ca: { caCertPem: ready.caPem } };
  let statId = 0;
  const stats = () =>
    new Promise((resolve, reject) => {
      const id = ++statId;
      setTimeout(() => reject(new Error('the proxy process did not answer a stats request')), 20000).unref();
      const onMessage = (message) => {
        if (message.type === 'stats' && message.id === id) {
          child.removeListener('message', onMessage);
          resolve(message);
        }
      };
      child.on('message', onMessage);
      child.send({ type: 'stats', id });
    });

  const results = [];
  const phase = async (name, count, fn) => {
    await stats(); // resets the event-loop histogram
    const t0 = performance.now();
    const failed = await fn();
    const seconds = (performance.now() - t0) / 1000;
    // Let the last records finish before reading memory.
    await new Promise((r) => setTimeout(r, 400));
    origin.seen.length = 0;
    origin.aborted.length = 0;
    const st = await stats();
    results.push({
      phase: name,
      requests: count,
      failed,
      seconds: seconds.toFixed(2),
      'req/s': Math.round(count / seconds),
      'loop max ms': st.loopMax.toFixed(0),
      heap: mb(st.heap),
      rss: mb(st.rss),
      fds: st.fds,
      records: st.records,
      open: st.open,
    });
    process.stderr.write(`  done: ${name}\n`);
    return st;
  };

  const start = await stats();

  // 1. Many small requests over a few keep-alive connections.
  {
    const count = n(20000);
    const agent = tunnelAgent(proxy, 'api.example.test', 32);
    await phase('small GET, HTTP/1.1 keep-alive', count, () => pool(count, 64, async (i) => (await request(agent, 'api.example.test', `/echo?i=${i}`)).status === 200));
    agent.destroy();
  }

  // 2. Agent-sized LLM calls: ~400 kB up, streamed response down.
  {
    const count = n(300);
    const body = llmBody(400 * 1024);
    const agent = tunnelAgent(proxy, 'api.anthropic.com', 8);
    await phase(`LLM-style POST (${Math.round(body.length / 1024)} kB up, SSE down)`, count, () =>
      pool(count, 8, async () => (await request(agent, 'api.anthropic.com', '/sse?ticks=2', { method: 'POST', headers: { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) }, body })).status === 200),
    );
    agent.destroy();
  }

  // 3. HTTP/2 with many concurrent streams.
  {
    const count = n(5000);
    const sessions = await Promise.all(
      Array.from({ length: 4 }, async () => {
        const socket = await tlsTunnel(proxy, 'h2.example.test', 443, { alpn: ['h2'] });
        const session = http2.connect('https://h2.example.test', { createConnection: () => socket });
        session.on('error', () => {});
        return session;
      }),
    );
    await phase('HTTP/2, 50 concurrent streams', count, () =>
      pool(count, 50, async (i) => {
        const stream = sessions[i % sessions.length].request({ ':method': 'POST', ':path': `/echo?i=${i}`, 'content-type': 'application/json' });
        stream.end(JSON.stringify({ i, cwd: `${FAKE.home}/x` }));
        let status = 0;
        stream.on('response', (h) => (status = h[':status']));
        await readAll(stream);
        return status === 200;
      }),
    );
    for (const s of sessions) s.destroy();
  }

  // 4. Requests abandoned at random points.
  {
    const count = n(2000);
    await phase('requests aborted mid-flight', count, () =>
      pool(count, 32, async (i) => {
        const socket = await tlsTunnel(proxy, 'flaky.example.test', 443);
        const mode = i % 4;
        if (mode === 0) socket.write('POST /echo HTTP/1.1\r\nHost: flaky.example.test\r\nContent-Length: 5000\r\n\r\npartial');
        else if (mode === 1) socket.write('GET /sse?ticks=20 HTTP/1.1\r\nHost: flaky.example.test\r\n\r\n');
        else if (mode === 2) socket.write('GET /slow?ms=50 HTTP/1.1\r\nHost: flaky.example.test\r\n\r\n');
        else socket.write('GET /big?size=2000000 HTTP/1.1\r\nHost: flaky.example.test\r\n\r\n');
        await new Promise((r) => setTimeout(r, 5 + (i % 20)));
        socket.destroy();
        return true;
      }),
    );
  }

  // 5. WebSocket connections with a stream of messages.
  {
    const connections = n(50);
    const perConnection = 200;
    await phase('WebSocket messages', connections * perConnection, () =>
      pool(connections, 10, async () => {
        const socket = await tlsTunnel(proxy, 'ws.example.test', 443);
        socket.write(`GET /socket HTTP/1.1\r\nHost: ws.example.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ${crypto.randomBytes(16).toString('base64')}\r\nSec-WebSocket-Version: 13\r\n\r\n`);
        await once(socket, 'data');
        let echoed = 0;
        socket.on('data', (c) => (echoed += c.length));
        for (let i = 0; i < perConnection; i++) socket.write(encodeFrame(JSON.stringify({ i, note: 'x'.repeat(200) })));
        const deadline = Date.now() + 5000;
        while (echoed < perConnection * 200 && Date.now() < deadline) await new Promise((r) => setTimeout(r, 5));
        socket.destroy();
        return echoed >= perConnection * 200;
      }),
    );
  }

  // 6. Opaque tunnels (clients that refuse interception).
  {
    const count = n(500);
    const agent = new http.Agent({ keepAlive: false });
    agent.createConnection = (options, callback) => {
      tlsTunnel(proxy, 'opaque.example.test', 443, { ca: origin.caPem }).then((socket) => callback(null, socket), callback);
    };
    await phase('opaque tunnels', count, () => pool(count, 32, async (i) => (await request(agent, 'opaque.example.test', `/echo?i=${i}`)).status === 200));
  }

  // 7. A burst of simultaneous connections.
  {
    const count = n(400);
    await phase('burst: simultaneous new connections', count, async () => {
      const outcomes = await Promise.all(
        Array.from({ length: count }, async (_, i) => {
          try {
            const { socket, status } = await connectTunnel(proxy, 'burst.example.test', 443);
            socket.destroy();
            return status === 200;
          } catch {
            return false;
          }
        }),
      );
      return outcomes.filter((ok) => !ok).length;
    });
  }

  // 8. Thousands of different hosts, as a crawling or research agent produces:
  //    a certificate, and possibly an upstream connection, for each one.
  {
    const count = n(3000);
    await phase('many distinct hosts (HTTP/1.1 and HTTP/2)', count, () =>
      pool(count, 24, async (i) => {
        const host = `site-${i}.crawl.example.test`;
        const useH2 = i % 2 === 0;
        const socket = await tlsTunnel(proxy, host, 443, { alpn: useH2 ? ['h2'] : ['http/1.1'] });
        try {
          if (useH2) {
            const session = http2.connect(`https://${host}`, { createConnection: () => socket });
            session.on('error', () => {});
            const stream = session.request({ ':path': '/echo' });
            let status = 0;
            stream.on('response', (h) => (status = h[':status']));
            await readAll(stream);
            session.destroy();
            return status === 200;
          }
          socket.write(`GET /echo HTTP/1.1\r\nHost: ${host}\r\nConnection: close\r\n\r\n`);
          const data = await readAll(socket);
          return data.subarray(0, 15).toString().includes('200');
        } finally {
          socket.destroy();
        }
      }),
    );
  }

  console.table(results);

  await new Promise((r) => setTimeout(r, 1500)); // idle sockets get a moment to be noticed
  const end = await stats();
  const total = results.reduce((sum, r) => sum + r.requests, 0);
  console.log(`proxy process: heap ${mb(start.heap)} -> ${mb(end.heap)}   rss ${mb(start.rss)} -> ${mb(end.rss)}   fds ${start.fds} -> ${end.fds}`);
  console.log(`requests seen: ${end.totalRequests}   records kept in memory: ${end.records}   still open: ${end.open}   hosts: ${end.hosts}`);
  console.log(`cached TLS contexts: ${end.contexts}   live upstream pools: ${end.upstreamPools}   upstream HTTP/2 sessions: ${end.h2Sessions}`);
  console.log(`heap per request handled: ${Math.round((end.heap - start.heap) / Math.max(1, total))} bytes`);
  console.log(`uncaught errors in the proxy: ${end.uncaught.length}${end.uncaught.length ? `\n${end.uncaught[0]}` : ''}`);

  child.send({ type: 'close' });
  const [closed] = await once(child, 'message');
  console.log(`after close: fds ${closed.fds}   handles ${closed.handles}${closed.kinds ? ` (${closed.kinds})` : ""}`);
  await origin.close();
  fs.rmSync(tmp, { recursive: true, force: true });
  const failed = results.reduce((sum, r) => sum + r.failed, 0);
  process.exit(end.uncaught.length || failed ? 1 : 0);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
