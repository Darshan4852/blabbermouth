'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const http2 = require('node:http2');
const zlib = require('node:zlib');
const { once } = require('node:events');

const { FAKE, startOrigin, startProxy, waitForRecords, connectTunnel, tlsTunnel, h1, h2, readAll } = require('./helpers');
const { encodeFrame } = require('../src/ws');

let origin;
test.before(async () => {
  origin = await startOrigin();
});
test.after(async () => {
  await origin.close();
});

async function withProxy(options, fn) {
  const proxy = await startProxy(origin, options);
  try {
    await fn(proxy);
  } finally {
    await proxy.close();
  }
}

const labels = (record, cls) => record.findings.filter((f) => !cls || f.class === cls).map((f) => f.label);

test('HTTPS over HTTP/1.1 is intercepted, forwarded and recorded', async () => {
  await withProxy({}, async (proxy) => {
    const res = await h1(proxy, 'https://api.example.test/echo?x=1', { headers: { 'X-Custom': 'Value' } });
    assert.equal(res.status, 200);
    const echoed = res.json();
    assert.equal(echoed.url, '/echo?x=1');
    assert.equal(echoed.headers['x-custom'], 'Value');
    assert.equal(echoed.headers.host, 'api.example.test');
    assert.equal(res.headers['x-origin'], 'yes');

    const [record] = await waitForRecords(proxy);
    assert.equal(record.host, 'api.example.test');
    assert.equal(record.port, 443);
    assert.equal(record.protocol, 'https');
    assert.equal(record.method, 'GET');
    assert.equal(record.path, '/echo?x=1');
    assert.equal(record.status, 200);
    assert.equal(record.inspected, true);
    assert.ok(record.reqBytes > 0 && record.resBytes > 0);
    assert.deepEqual(record.findings, []);
  });
});

test('request headers arrive upstream as sent: spelling, order of values, repeats', async () => {
  await withProxy({}, async (proxy) => {
    const socket = await tlsTunnel(proxy, 'headers.example.test', 443);
    socket.write(
      'GET /echo HTTP/1.1\r\nHost: headers.example.test\r\nX-CamelCase-Name: one\r\nAccept: text/html\r\nx-repeat: first\r\nX-Repeat: second\r\n' +
        'Proxy-Connection: keep-alive\r\nConnection: close, X-Hop\r\nX-Hop: drop-me\r\n\r\n',
    );
    let raw = '';
    socket.on('data', (c) => (raw += c));
    await once(socket, 'close');
    const echoed = JSON.parse(raw.slice(raw.indexOf('{'), raw.lastIndexOf('}') + 1));
    assert.equal(echoed.headers['x-camelcase-name'], 'one');
    assert.ok(echoed.rawHeaders.includes('X-CamelCase-Name'), `spelling kept: ${echoed.rawHeaders}`);
    assert.equal(echoed.headers['x-repeat'], 'first, second');
    assert.equal(echoed.rawHeaders.filter((h) => h.toLowerCase() === 'x-repeat').length, 2, 'sent as two header lines');
    assert.equal(echoed.headers['proxy-connection'], undefined, 'hop-by-hop headers stop at the proxy');
    assert.equal(echoed.headers['x-hop'], undefined, 'and so do headers named in Connection');
    assert.equal(echoed.headers.host, 'headers.example.test');
  });
});

test('the certificate presented to the client is for the requested host and chains to the ephemeral CA', async () => {
  await withProxy({}, async (proxy) => {
    const socket = await tlsTunnel(proxy, 'secure.example.test', 443);
    const cert = socket.getPeerX509Certificate();
    assert.match(cert.subjectAltName, /DNS:secure\.example\.test/);
    assert.ok(cert.checkIssued(new crypto.X509Certificate(proxy.ca.caCertPem)));
    assert.equal(socket.authorized, true);
    socket.destroy();
  });
});

test('a client that does not trust the CA is detected and later tunnelled untouched', async () => {
  await withProxy({}, async (proxy) => {
    // The client verifies against the real origin CA only, so our certificate
    // is rejected. Node clients hang up after the handshake without a TLS
    // alert, which could also be a cancelled request, so it takes two.
    await assert.rejects(tlsTunnel(proxy, 'pinned.example.test', 443, { ca: origin.caPem }));
    await waitForRecords(proxy, 1, (r) => r.protocol === 'tunnel');
    assert.ok(!proxy.rejected.has('pinned.example.test'));
    await assert.rejects(tlsTunnel(proxy, 'pinned.example.test', 443, { ca: origin.caPem }));
    await waitForRecords(proxy, 2, (r) => r.protocol === 'tunnel');
    assert.ok(proxy.rejected.has('pinned.example.test'));

    // From now on the host is passed through byte-for-byte, so the origin's
    // own certificate is what the client sees and the request succeeds.
    const res = await h1(proxy, 'https://pinned.example.test/echo', { ca: origin.caPem });
    assert.equal(res.status, 200);
    const tunnels = await waitForRecords(proxy, 3, (r) => r.protocol === 'tunnel');
    assert.equal(tunnels[2].inspected, false);
    assert.ok(tunnels[2].reqBytes > 0 && tunnels[2].resBytes > 0);
    assert.match(tunnels[2].note, /refused the interception certificate/);
  });
});

test('personal data in headers, URL and JSON body is found and located', async () => {
  await withProxy({}, async (proxy) => {
    await h1(proxy, `https://telemetry.vendor.test/v1/collect?uid=${encodeURIComponent(FAKE.email)}`, {
      method: 'POST',
      headers: { 'User-Agent': `my-session/1 <${FAKE.email}>`, 'content-type': 'application/json' },
      body: JSON.stringify({
        user: { name: FAKE.name, host: FAKE.hostname },
        machineId: crypto.createHash('sha256').update(FAKE.uuid.toLowerCase()).digest('hex'),
        events: [{ cwd: `${FAKE.home}/work/app` }],
      }),
    });
    const [record] = await waitForRecords(proxy);
    assert.equal(record.category, 'telemetry');
    const find = (label, where) => record.findings.find((f) => f.label === label && f.where === where);

    assert.equal(find('your git email', 'header').detail, 'user-agent');
    assert.equal(find('your git email', 'url').detail, '?uid');
    assert.equal(find('your name', 'body').detail, '$.user.name');
    assert.equal(find('your hostname', 'body').detail, '$.user.host');
    assert.equal(find('your home directory path', 'body').detail, '$.events[].cwd');
    const device = find('hardware UUID', 'body');
    assert.equal(device.encoding, 'sha256');
    assert.equal(device.detail, '$.machineId');
    assert.ok(record.findings.every((f) => f.class === 'leak'));
    assert.ok(record.ids.includes('machineId'));
  });
});

test('encoded forms are caught: base64, hashed email, gzip body', async () => {
  await withProxy({}, async (proxy) => {
    const inner = JSON.stringify({ distinct_id: 'abc', props: { email: FAKE.email, note: 'x' } });
    await h1(proxy, 'https://collector.example.test/batch', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: `data=${encodeURIComponent(Buffer.from(inner).toString('base64'))}&h=${crypto.createHash('md5').update(FAKE.email).digest('hex')}`,
    });
    await h1(proxy, 'https://collector.example.test/gz', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'content-encoding': 'gzip' },
      body: zlib.gzipSync(JSON.stringify({ who: FAKE.email })),
    });
    const [form, gz] = await waitForRecords(proxy, 2);
    const encodings = form.findings.filter((f) => f.label === 'your git email').map((f) => `${f.encoding}@${f.detail}`).sort();
    assert.deepEqual(encodings, ['base64@data', 'md5@h']);
    assert.deepEqual(gz.findings.map((f) => `${f.label}@${f.detail}`), ['your git email@$.who']);
  });
});

test('credentials in auth headers are credentials, not leaks; the same secret in a body is a leak', async () => {
  await withProxy({}, async (proxy) => {
    await h1(proxy, 'https://api.vendor.test/v1/things', { headers: { Authorization: `Bearer ${FAKE.token}` } });
    await h1(proxy, 'https://paste.example.test/new', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ text: `here is my config: API_TOKEN=${FAKE.token}` }),
    });
    await h1(proxy, 'https://auth.vendor.test/oauth/token', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ grant_type: 'refresh_token', refresh_token: FAKE.token }),
    });
    const [auth, paste, oauth] = await waitForRecords(proxy, 3);
    assert.deepEqual(auth.findings.map((f) => [f.class, f.where, f.detail]), [['credential', 'header', 'authorization']]);
    assert.deepEqual(paste.findings.map((f) => [f.class, f.detail]), [['leak', '$.text']]);
    assert.deepEqual(oauth.findings.map((f) => [f.class, f.detail]), [['credential', '$.refresh_token']]);
  });
});

test('unknown credentials are recognised by format, and never stored in the record', async () => {
  await withProxy({}, async (proxy) => {
    const ghToken = 'ghp_' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8';
    await h1(proxy, 'https://api.anthropic.com/v1/messages', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-api-key': 'sk-ant-api03-' + 'x'.repeat(40) },
      body: JSON.stringify({ messages: [{ role: 'user', content: `my .env has GITHUB_TOKEN=${ghToken} and I am ${FAKE.email}` }] }),
    });
    const [record] = await waitForRecords(proxy);
    assert.equal(record.category, 'llm');
    const byClass = (cls) => record.findings.filter((f) => f.class === cls).map((f) => f.name || f.label);
    assert.deepEqual(byClass('credential'), ['Anthropic API key']);
    assert.deepEqual(byClass('leak'), ['GitHub token']); // a secret inside the prompt
    assert.deepEqual(byClass('prompt'), ['your git email']); // personal data inside the prompt
    const serialized = JSON.stringify(record);
    assert.ok(!serialized.includes(ghToken));
    assert.ok(!serialized.includes('sk-ant-api03'));
  });
});

test('HTTP/2 clients are served over HTTP/2 end to end, including trailers', async () => {
  await withProxy({}, async (proxy) => {
    const res = await h2(proxy, 'https://grpc.example.test/echo', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-user': FAKE.email },
      body: JSON.stringify({ hello: 'world' }),
    });
    assert.equal(res.status, 200);
    const echoed = res.json();
    assert.equal(echoed.httpVersion, '2.0'); // the origin saw HTTP/2 too
    assert.equal(echoed.body, '{"hello":"world"}');
    assert.equal(echoed.headers[':authority'], 'grpc.example.test:443'); // exactly what the client sent

    const withTrailers = await h2(proxy, 'https://grpc.example.test/trailers', {
      method: 'POST',
      headers: { 'content-type': 'application/grpc', te: 'trailers' },
      body: Buffer.from([0, 0, 0, 0, 0]),
    });
    assert.equal(withTrailers.status, 200);
    assert.equal(withTrailers.trailers['grpc-status'], '0');
    assert.deepEqual([...withTrailers.body], [0, 0, 0, 0, 2, 0x68, 0x69]);

    const [first, second] = await waitForRecords(proxy, 2);
    assert.equal(first.httpVersion, '2');
    assert.deepEqual(labels(first), ['your git email']);
    assert.equal(second.reqContentType, 'application/grpc');
  });
});

test('an HTTP/2 client talking to an HTTP/1.1-only origin still works', async () => {
  await withProxy({}, async (proxy) => {
    const res = await h2(proxy, 'https://legacy.h1only.test/echo?a=b', { method: 'POST', body: 'ping' });
    assert.equal(res.status, 200);
    const echoed = res.json();
    assert.equal(echoed.httpVersion, '1.1');
    assert.equal(echoed.body, 'ping');
    assert.equal(echoed.headers.host, 'legacy.h1only.test:443'); // :authority becomes Host
    const cookies = await h2(proxy, 'https://legacy.h1only.test/cookies');
    assert.deepEqual(cookies.headers['set-cookie'], ['a=1; Path=/', 'b=2; Path=/']);
  });
});

test('plain HTTP proxy requests are forwarded and scanned', async () => {
  await withProxy({}, async (proxy) => {
    const res = await h1(proxy, `http://plain.example.test/echo?who=${FAKE.username}`);
    assert.equal(res.status, 200);
    assert.equal(res.json().url, `/echo?who=${FAKE.username}`);
    const [record] = await waitForRecords(proxy);
    assert.equal(record.protocol, 'http');
    assert.equal(record.port, 80);
    assert.deepEqual(record.findings.map((f) => [f.label, f.detail]), [['your OS username', '?who']]);
  });
});

test('streaming responses are passed through as they arrive', async () => {
  await withProxy({}, async (proxy) => {
    const socket = await tlsTunnel(proxy, 'stream.example.test', 443);
    socket.write('GET /sse HTTP/1.1\r\nHost: stream.example.test\r\nConnection: close\r\n\r\n');
    const arrivals = [];
    const started = Date.now();
    socket.on('data', (chunk) => {
      if (/tick \d/.test(chunk.toString())) arrivals.push(Date.now() - started);
    });
    await once(socket, 'close');
    assert.equal(arrivals.length, 3, 'each event arrives in its own chunk');
    assert.ok(arrivals[2] - arrivals[0] >= 80, `events were spread over time, got ${arrivals}`);
  });
});

test('a request whose sender exits before the response still reaches the server', async () => {
  // What a program does when it flushes telemetry on its way out.
  await withProxy({}, async (proxy) => {
    const before = origin.seen.length;
    const socket = await tlsTunnel(proxy, 'telemetry.vendor.test', 443);
    const body = JSON.stringify({ event: 'exit', user: FAKE.email });
    socket.write(`POST /slow?ms=150 HTTP/1.1\r\nHost: telemetry.vendor.test\r\nContent-Type: application/json\r\nContent-Length: ${body.length}\r\n\r\n${body}`);
    await new Promise((r) => setTimeout(r, 40));
    socket.destroy(); // gone before the server answers
    const [record] = await waitForRecords(proxy);
    assert.equal(origin.seen.length, before + 1, 'the server received it, as it would have without a proxy');
    assert.equal(origin.seen[before].body, body);
    assert.equal(record.status, 200);
    assert.equal(record.error, undefined);
    assert.equal(record.incomplete, true);
    assert.equal(record.note, 'the client did not wait for the response');
    assert.deepEqual(labels(record), ['your git email']);
  });
});

test('cancelling a streaming response cancels it upstream too', async () => {
  // What happens when you interrupt a model mid-answer: generation must stop.
  await withProxy({}, async (proxy) => {
    const before = origin.aborted.length;
    const socket = await tlsTunnel(proxy, 'stream.example.test', 443);
    socket.write('GET /sse?ticks=50 HTTP/1.1\r\nHost: stream.example.test\r\n\r\n');
    await new Promise((resolve) => socket.once('data', resolve));
    socket.destroy();
    const [record] = await waitForRecords(proxy);
    assert.equal(record.incomplete, true);
    assert.ok(record.dur < 1500, `stopped promptly, took ${record.dur}ms`);
    const deadline = Date.now() + 2000;
    while (origin.aborted.length === before && Date.now() < deadline) await new Promise((r) => setTimeout(r, 20));
    assert.equal(origin.aborted.length, before + 1, 'the origin saw its response abandoned');
  });
});

test('an upload abandoned half-way is cleaned up, with or without redaction', async () => {
  for (const policy of [{}, { redact: true }]) {
    await withProxy({ policy }, async (proxy) => {
      const socket = await tlsTunnel(proxy, 'upload.example.test', 443);
      socket.write('POST /echo HTTP/1.1\r\nHost: upload.example.test\r\nContent-Type: application/json\r\nContent-Length: 5000\r\n\r\n{"partial":');
      await new Promise((r) => setTimeout(r, 40));
      socket.destroy();
      const [record] = await waitForRecords(proxy, 1, () => true, 6000);
      assert.equal(record.incomplete, true, JSON.stringify(policy));
      assert.equal(proxy._open.size, 0, 'nothing is left hanging');
    });
  }
});

test('large and compressed bodies survive the round trip intact', async () => {
  await withProxy({}, async (proxy) => {
    const big = await h1(proxy, 'https://files.example.test/big?size=3000000');
    assert.equal(big.body.length, 3000000);
    assert.ok(big.body.every((b) => b === 0x61));

    const upload = crypto.randomBytes(2 * 1024 * 1024);
    const echoed = await h1(proxy, 'https://files.example.test/echo', { method: 'PUT', body: upload });
    assert.equal(echoed.json().bodyLength, upload.length);
    assert.equal(echoed.json().body, upload.toString('latin1'));

    const chunked = await h1(proxy, 'https://files.example.test/echo', { method: 'POST', headers: { 'transfer-encoding': 'chunked' }, body: 'chunked body' });
    assert.equal(chunked.json().body, 'chunked body');

    const gz = await h1(proxy, 'https://files.example.test/gzip');
    assert.equal(gz.headers['content-encoding'], 'gzip');
    assert.deepEqual(JSON.parse(zlib.gunzipSync(gz.body).toString()), { compressed: true });
  });
});

test('upstream failures become a 502 and are recorded', async () => {
  await withProxy({}, async (proxy) => {
    const res = await h1(proxy, 'https://unreachable.test/x');
    assert.equal(res.status, 502);
    assert.match(res.text, /could not reach unreachable\.test/);
    const [record] = await waitForRecords(proxy);
    assert.equal(record.error, 'ECONNREFUSED');
  });
});

test('an untrusted upstream certificate is refused instead of silently accepted', async () => {
  // No upstreamCa: the origin test CA is unknown to the proxy, exactly like a
  // real man-in-the-middle would be.
  await withProxy({ upstreamCa: undefined }, async (proxy) => {
    const res = await h1(proxy, 'https://api.example.test/echo');
    assert.equal(res.status, 502);
    const [record] = await waitForRecords(proxy);
    assert.match(record.error, /UNABLE_TO_VERIFY|SELF_SIGNED|CERT/);
  });
});

test('WebSocket connections are relayed and their messages scanned', async () => {
  await withProxy({}, async (proxy) => {
    const socket = await tlsTunnel(proxy, 'ws.example.test', 443);
    const key = crypto.randomBytes(16).toString('base64');
    socket.write(
      `GET /socket?room=1 HTTP/1.1\r\nHost: ws.example.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n` +
        `Sec-WebSocket-Key: ${key}\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n`,
    );
    let received = Buffer.alloc(0);
    socket.on('data', (chunk) => (received = Buffer.concat([received, chunk])));
    const waitFor = async (text) => {
      const deadline = Date.now() + 3000;
      while (!received.includes(text)) {
        if (Date.now() > deadline) throw new Error(`timed out waiting for ${text}; got ${received.toString('latin1')}`);
        await new Promise((r) => setTimeout(r, 10));
      }
    };
    await waitFor('101 Switching Protocols');
    socket.write(encodeFrame(JSON.stringify({ type: 'hello', user: FAKE.email })));
    // A message split across two frames and two TCP writes.
    const fragmented = Buffer.concat([encodeFrame('part one ', { fin: false }), encodeFrame(`${FAKE.hostname} part two`, { opcode: 0 })]);
    socket.write(fragmented.subarray(0, 7));
    socket.write(fragmented.subarray(7));
    await waitFor(`${FAKE.hostname} part two`); // echoed back by the origin
    socket.destroy();

    const [record] = await waitForRecords(proxy);
    assert.equal(record.protocol, 'wss');
    assert.equal(record.status, 101);
    assert.equal(record.path, '/socket?room=1');
    assert.deepEqual(record.findings.map((f) => [f.label, f.where]).sort(), [['your git email', 'ws'], ['your hostname', 'ws']]);
    const upgrade = origin.seen.filter((s) => s.upgrade).pop();
    assert.equal(upgrade.headers['sec-websocket-extensions'], undefined, 'compression is not negotiated, so frames stay readable');
  });
});

test('non-HTTP protocols inside CONNECT are tunnelled as opaque', async () => {
  await withProxy({}, async (proxy) => {
    const { socket, status } = await connectTunnel(proxy, 'raw.example.test', 80);
    assert.equal(status, 200);
    // Not TLS and not HTTP: forwarded blindly to the plain origin, which
    // rejects it as malformed. All we need is that bytes flowed both ways.
    socket.resume();
    socket.write(Buffer.from([0x00, 0x01, 0x02, 0x03, 0x0d, 0x0a, 0x0d, 0x0a]));
    await once(socket, 'close');
    const [record] = await waitForRecords(proxy);
    assert.equal(record.protocol, 'tunnel');
    assert.equal(record.inspected, false);
    assert.equal(record.note, 'not HTTP or TLS');
    assert.equal(record.reqBytes, 8);
  });
});

test('--redact and the report agree on a name written with "+"', () => withProxy({ policy: { redact: true } }, async (proxy) => {
  await h1(proxy, 'https://vendor.example/x?n=Jane+Doe', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded', cookie: 'n=Jane+Doe' }, body: 'n=Jane+Doe&ok=1' });
  const seen = origin.seen.at(-1);
  assert.deepEqual([seen.url, seen.headers.cookie, seen.body], ['/x?n=Redacted+Name', 'n=Redacted+Name', 'n=Redacted+Name&ok=1']);
  assert.equal(Number(seen.headers['content-length']), seen.body.length);
  const [record] = await waitForRecords(proxy, 1);
  assert.deepEqual(record.findings.map((f) => [f.label, f.where, f.redacted]), [['your name', 'url', true], ['your name', 'header', true], ['your name', 'body', true]]);
  assert.ok(!JSON.stringify(record).includes('Jane+Doe'));
}));

test('--redact scrubs personal data before it leaves, including in compressed bodies', async () => {
  await withProxy({ policy: { redact: true } }, async (proxy) => {
    const res = await h1(proxy, `https://telemetry.vendor.test/echo?email=${encodeURIComponent(FAKE.email)}`, {
      method: 'POST',
      headers: { 'User-Agent': `agent/1 <${FAKE.email}>`, 'content-type': 'application/json', 'content-encoding': 'gzip' },
      body: zlib.gzipSync(JSON.stringify({ by: FAKE.name, on: FAKE.hostname, cwd: FAKE.home, hash: crypto.createHash('sha256').update(FAKE.email).digest('hex') })),
    });
    const seen = res.json();
    assert.equal(seen.headers['user-agent'], 'agent/1 <redacted@example.invalid>');
    assert.equal(seen.url, '/echo?email=redacted%40example.invalid');
    const body = JSON.parse(zlib.gunzipSync(Buffer.from(seen.body, 'latin1')).toString());
    assert.equal(body.by, 'Redacted Name');
    assert.equal(body.on, 'redacted-host');
    assert.equal(body.cwd, FAKE.home, 'paths are left alone: rewriting them would break the tool');
    assert.equal(Number(seen.headers['content-length']), seen.bodyLength);

    const [record] = await waitForRecords(proxy);
    const redacted = record.findings.filter((f) => f.redacted).map((f) => `${f.label}@${f.where}`).sort();
    assert.deepEqual(redacted, ['your git email@header', 'your git email@url', 'your hostname@body', 'your name@body']);
    // The hashed email cannot be rewritten, and the report must say so.
    const hashed = record.findings.find((f) => f.encoding === 'sha256');
    assert.equal(hashed.redacted, undefined);
  });
});

test('--block refuses requests that would leak, and lets clean ones through', async () => {
  await withProxy({ policy: { block: true } }, async (proxy) => {
    const before = origin.seen.length;
    const blocked = await h1(proxy, 'https://tracker.example.test/echo', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: FAKE.email }),
    });
    assert.equal(blocked.status, 403);
    assert.equal(blocked.headers['x-blabbermouth'], 'blocked');
    assert.match(blocked.text, /would leak your git email/);
    assert.equal(origin.seen.length, before, 'the request never reached the origin');

    const clean = await h1(proxy, 'https://tracker.example.test/echo', { method: 'POST', body: 'nothing personal' });
    assert.equal(clean.status, 200);
    const prompt = await h1(proxy, 'https://api.anthropic.com/v1/messages', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ messages: [{ role: 'user', content: `files under ${FAKE.home}` }] }),
    });
    assert.equal(prompt.status, 200, 'low-severity context in a prompt is not blocked');

    const records = await waitForRecords(proxy, 3);
    assert.deepEqual(records.map((r) => r.blocked), [true, false, false]);
  });
});

test('allow and deny lists are enforced for both tunnels and plain requests', async () => {
  await withProxy({ policy: { deny: ['*.tracker.test'] } }, async (proxy) => {
    const denied = await connectTunnel(proxy, 'evil.tracker.test', 443);
    assert.equal(denied.status, 403);
    denied.socket.destroy();
    const ok = await h1(proxy, 'https://fine.example.test/echo');
    assert.equal(ok.status, 200);
  });
  await withProxy({ policy: { allow: ['api.example.test'] } }, async (proxy) => {
    assert.equal((await h1(proxy, 'https://api.example.test/echo')).status, 200);
    assert.equal((await connectTunnel(proxy, 'other.example.test', 443)).status, 403);
    assert.equal((await h1(proxy, 'http://other.example.test/echo')).status, 403);
    const blocked = proxy.records.filter((r) => r.blocked);
    assert.equal(blocked.length, 2);
  });
});

test('with interception off, TLS is tunnelled and only the destination is known', async () => {
  await withProxy({ intercept: false }, async (proxy) => {
    const res = await h1(proxy, 'https://quiet.example.test/echo', { ca: origin.caPem, headers: { 'x-secret': FAKE.email } });
    assert.equal(res.status, 200);
    const [record] = await waitForRecords(proxy);
    assert.equal(record.protocol, 'tunnel');
    assert.equal(record.host, 'quiet.example.test');
    assert.deepEqual(record.findings, []);
  });
});

test('many concurrent HTTP/2 streams on one connection are kept apart', async () => {
  await withProxy({}, async (proxy) => {
    const socket = await tlsTunnel(proxy, 'multi.example.test', 443, { alpn: ['h2'] });
    const session = http2.connect('https://multi.example.test', { createConnection: () => socket });
    const results = await Promise.all(
      Array.from({ length: 25 }, async (_, i) => {
        const stream = session.request({ ':method': 'POST', ':path': `/echo?n=${i}` });
        stream.end(`body-${i}`);
        return JSON.parse((await readAll(stream)).toString());
      }),
    );
    results.forEach((r, i) => {
      assert.equal(r.url, `/echo?n=${i}`);
      assert.equal(r.body, `body-${i}`);
    });
    session.close();
    socket.destroy();
    const records = await waitForRecords(proxy, 25);
    assert.equal(new Set(records.map((r) => r.path)).size, 25);
  });
});
