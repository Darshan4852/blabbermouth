'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const zlib = require('node:zlib');
const { Scanner, decodeBody, encodeBody, decodeGrpc } = require('../src/scan');
const { FAKE, fakeWires } = require('./helpers');

const scanner = new Scanner(fakeWires());
const scan = (request) => scanner.scanRequest({ host: 'vendor.example', category: 'other', url: '/', headers: [], ...request });
const where = (result) => result.findings.map((f) => `${f.label} @ ${f.where}:${f.detail}${f.encoding === 'plain' ? '' : ` (${f.encoding})`}`).sort();

test('bodies are decoded whatever their content encoding, even when truncated', () => {
  const text = Buffer.from(JSON.stringify({ email: FAKE.email, filler: 'x'.repeat(5000) }));
  for (const encoding of ['gzip', 'deflate', 'br', ...(zlib.zstdCompressSync ? ['zstd'] : [])]) {
    const encoded = encodeBody(text, encoding);
    assert.deepEqual(decodeBody(encoded, encoding), { data: text, encoding }, encoding);
  }
  // No header at all: recognised by magic number.
  assert.equal(decodeBody(zlib.gzipSync(text), '').encoding, 'gzip');
  // Only the first part of a compressed body was captured.
  const partial = decodeBody(zlib.gzipSync(text).subarray(0, 60), 'gzip');
  assert.equal(partial.encoding, 'gzip');
  assert.ok(partial.data.toString().includes(FAKE.email));
  // Unknown encodings are passed over, and said to be.
  assert.equal(decodeBody(Buffer.from('opaque'), 'compress').undecoded, 'compress');
  assert.deepEqual(decodeBody(Buffer.alloc(0), 'gzip').data.length, 0);
});

test('gRPC frames are unwrapped, compressed or not', () => {
  const frame = (payload, compressed) => {
    const body = compressed ? zlib.gzipSync(payload) : Buffer.from(payload);
    const head = Buffer.alloc(5);
    head[0] = compressed ? 1 : 0;
    head.writeUInt32BE(body.length, 1);
    return Buffer.concat([head, body]);
  };
  const stream = Buffer.concat([frame('first message', false), frame(`second: ${FAKE.email}`, true)]);
  assert.equal(decodeGrpc(stream, 'gzip').toString(), `first messagesecond: ${FAKE.email}`);
  const result = scan({ body: stream, contentType: 'application/grpc+proto', grpcEncoding: 'gzip' });
  assert.deepEqual(where(result), ['your git email @ body:']);
});

test('URL findings name the query parameter, and decode percent-encoding', () => {
  const result = scan({ url: `/track/${FAKE.username}?e=${encodeURIComponent(FAKE.email)}&n=${FAKE.name.replace(' ', '+')}&session_id=abc123` });
  assert.deepEqual(where(result), ['your OS username @ url:path', 'your git email @ url:?e', 'your name @ url:?n']);
  assert.deepEqual(result.ids, ['session_id']);
});

test('header findings name the header; bytes are compared as sent', () => {
  const wires = [...fakeWires(), { id: 'w10', kind: 'name', label: 'accented name', value: 'José Núñez', severity: 'high' }];
  const s = new Scanner(wires);
  // Node hands header values over as one char per byte.
  const onTheWire = Buffer.from('agent/1 (José Núñez)', 'utf8').toString('latin1');
  const result = s.scanRequest({ host: 'h.example', category: 'other', url: '/', headers: [['User-Agent', onTheWire], [':path', FAKE.email], ['X-Host', FAKE.hostname]] });
  assert.deepEqual(result.findings.map((f) => `${f.label} @ ${f.detail}`).sort(), ['accented name @ user-agent', 'your hostname @ x-host']);
});

test('JSON findings name the field; array positions are generalised', () => {
  const result = scan({
    contentType: 'application/json',
    body: Buffer.from(JSON.stringify({ items: [{ a: 1 }, { owner: { mail: FAKE.email } }, { owner: { mail: FAKE.email } }], 'odd key': FAKE.hostname })),
  });
  assert.deepEqual(where(result), ['your git email @ body:$.items[].owner.mail', 'your hostname @ body:$["odd key"]']);
  assert.equal(result.findings.find((f) => f.label === 'your git email').count, 2);
});

test('escaped JSON, newline-delimited JSON and form bodies are understood', () => {
  const escaped = `{"cwd":"${FAKE.home.replace(/\//g, '\\/')}\\/app","who":"jane.doe\\u0040example.com"}`;
  assert.deepEqual(where(scan({ contentType: 'application/json', body: Buffer.from(escaped) })), ['your git email @ body:$.who', 'your home directory path @ body:$.cwd']);

  const ndjson = `${JSON.stringify({ type: 'header' })}\n${JSON.stringify({ user: { email: FAKE.email } })}\n`;
  assert.deepEqual(where(scan({ contentType: 'application/x-sentry-envelope', body: Buffer.from(ndjson) })), ['your git email @ body:$[].user.email']);

  const form = `event=signup&email=${encodeURIComponent(FAKE.email)}&distinct_id=42x`;
  const result = scan({ contentType: 'application/x-www-form-urlencoded', body: Buffer.from(form) });
  assert.deepEqual(where(result), ['your git email @ body:email']);
  assert.deepEqual(result.ids, ['distinct_id', 'email']);
});

test('binary bodies are searched as raw bytes', () => {
  const protobufish = Buffer.concat([Buffer.from([0x0a, 0x14]), Buffer.from(FAKE.email), Buffer.from([0x12, 0x00, 0xff, 0xfe])]);
  assert.deepEqual(where(scan({ contentType: 'application/x-protobuf', body: protobufish })), ['your git email @ body:']);
});

test('a username inside the home directory path is not reported twice', () => {
  const both = scan({ contentType: 'application/json', body: Buffer.from(JSON.stringify({ cwd: `${FAKE.home}/x`, note: `by ${FAKE.username}` })) });
  assert.deepEqual(where(both), ['your OS username @ body:$.note', 'your home directory path @ body:$.cwd']);
  const mixed = scan({ contentType: 'application/json', body: Buffer.from(JSON.stringify({ line: `${FAKE.home}/x owned by ${FAKE.username}` })) });
  assert.equal(mixed.findings.find((f) => f.kind === 'username').count, 1);
});

test('classification: credential use, leak, and prompt', () => {
  const cls = (request) => Object.fromEntries(scan(request).findings.map((f) => [`${f.label}@${f.where}:${f.detail}`, f.class]));
  assert.deepEqual(cls({ headers: [['X-Api-Key', FAKE.token]] }), { 'FAKE_API_TOKEN (env)@header:x-api-key': 'credential' });
  assert.deepEqual(cls({ headers: [['Authorization', `Basic ${Buffer.from(`jane:${FAKE.token}`).toString('base64')}`]] }), { 'FAKE_API_TOKEN (env)@header:authorization': 'credential' });
  assert.deepEqual(cls({ url: `/v1/x?access_token=${FAKE.token}` }), { 'FAKE_API_TOKEN (env)@url:?access_token': 'credential' });
  assert.deepEqual(cls({ url: `/v1/x?q=${FAKE.token}` }), { 'FAKE_API_TOKEN (env)@url:?q': 'leak' });
  assert.deepEqual(cls({ headers: [['X-Debug-Info', FAKE.token]] }), { 'FAKE_API_TOKEN (env)@header:x-debug-info': 'leak' });
  assert.deepEqual(cls({ contentType: 'application/json', body: Buffer.from(JSON.stringify({ client_secret: FAKE.token })) }), { 'FAKE_API_TOKEN (env)@body:$.client_secret': 'credential' });
  assert.deepEqual(cls({ contentType: 'application/json', body: Buffer.from(JSON.stringify({ log: `token is ${FAKE.token}` })) }), { 'FAKE_API_TOKEN (env)@body:$.log': 'leak' });

  const llm = { category: 'llm', host: 'api.anthropic.com', contentType: 'application/json', body: Buffer.from(JSON.stringify({ messages: [{ content: `${FAKE.email} ${FAKE.token}` }] })) };
  assert.deepEqual(cls(llm), { 'your git email@body:$.messages[].content': 'prompt', 'FAKE_API_TOKEN (env)@body:$.messages[].content': 'leak' });
  assert.deepEqual(cls({ category: 'llm', headers: [['X-User', FAKE.email]] }), { 'your git email@header:x-user': 'leak' }, 'only the body of an LLM request counts as prompt');
});

test('your own repo is not a leak when talking to code hosting, but is elsewhere', () => {
  assert.deepEqual(scan({ category: 'code', url: `/${FAKE.repo}.git/info/refs` }).findings, []);
  assert.deepEqual(where(scan({ category: 'telemetry', url: `/collect?repo=${encodeURIComponent(FAKE.repo)}` })), [`your repo (${FAKE.repo}) @ url:?repo`]);
  const hashed = crypto.createHash('sha256').update(FAKE.repo).digest('hex');
  assert.deepEqual(where(scan({ category: 'telemetry', url: `/collect?p=${hashed}` })), [`your repo (${FAKE.repo}) @ url:?p (sha256)`]);
});

test('well-known credential formats are detected without being told about them', () => {
  const samples = {
    'GitHub token': 'ghp_' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8',
    'Anthropic API key': 'sk-ant-' + 'api03-' + 'a'.repeat(40),
    'OpenAI API key': 'sk-' + 'proj-' + 'b'.repeat(40),
    'AWS access key ID': 'AKIA' + 'IOSFODNN7EXAMPLE',
    'Slack token': 'xoxb-' + '1234567890-abcdefghij',
    'Google API key': 'AIza' + 'c'.repeat(35),
    'npm token': 'npm_' + 'd'.repeat(36),
    'Stripe secret key': 'sk_' + 'live_' + 'e'.repeat(24),
    'private key': '-----BEGIN OPENSSH PRIVATE KEY-----',
    JWT: ['eyJhbGciOiJIUzI1NiJ9', 'eyJzdWIiOiIxMjM0NTY3ODkwIn0', 'dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U'].join('.'),
  };
  for (const [type, value] of Object.entries(samples)) {
    const result = scan({ contentType: 'application/json', body: Buffer.from(JSON.stringify({ note: `found ${value} in a file` })) });
    assert.deepEqual(result.findings.map((f) => [f.name, f.class, f.detail]), [[type, 'leak', '$.note']], type);
    assert.ok(!JSON.stringify(result).includes(value.slice(8)), `${type} value is not kept`);
  }
  // The same token seen twice is one tripwire, so its spread can be tracked.
  const token = samples['GitHub token'];
  const a = scan({ host: 'a.example', headers: [['Authorization', `token ${token}`]] }).findings[0];
  const b = scan({ host: 'b.example', headers: [['Authorization', `token ${token}`]] }).findings[0];
  assert.equal(a.wire, b.wire);
  // Neither host is GitHub, so the Authorization header does not excuse it.
  assert.deepEqual([a.class, a.belongs], ['leak', 'github.com']);
  // A secret we already know by name is reported under that name only.
  assert.deepEqual(scan({ headers: [['Authorization', `Bearer ${FAKE.token}`]] }).findings.map((f) => f.label), ['FAKE_API_TOKEN (env)']);
});

test('ordinary traffic produces no findings', () => {
  const result = scan({
    url: '/packages/left-pad?version=1.3.0',
    headers: [['User-Agent', 'npm/11.5.1 node/v24.6.0 darwin arm64'], ['Accept', 'application/json'], ['If-None-Match', '"a1b2c3d4e5f60718293a4b5c6d7e8f90"']],
    contentType: 'application/json',
    body: Buffer.from(JSON.stringify({ name: 'left-pad', dist: { shasum: 'da39a3ee5e6b4b0d3255bfef95601890afd80709' }, sk: 'sk-not-long-enough' })),
  });
  assert.deepEqual(result.findings, []);
  assert.deepEqual(result.ids, []);
});

test('mask() removes secrets and names personal values instead of repeating them', () => {
  const masked = scanner.mask(`/u/${FAKE.username}?email=${encodeURIComponent(FAKE.email)}&t=${FAKE.token}&api_key=whatever&page=2`);
  assert.equal(masked, '/u/‹your OS username›?email=‹your git email›&t=‹secret›&api_key=‹secret›&page=2');
  assert.ok(!scanner.mask(`Bearer ${'ghp_' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8'}`).includes('A1b2'));
});

test('redaction rewrites URL, headers and compressed bodies, and reports what it changed', () => {
  const request = {
    url: `/v1/collect?email=${encodeURIComponent(FAKE.email)}`,
    headers: [['User-Agent', `tool/1 (${FAKE.email})`], ['X-Machine', FAKE.uuid]],
    contentEncoding: 'gzip',
    body: zlib.gzipSync(JSON.stringify({ name: FAKE.name, host: FAKE.hostname, home: FAKE.home, token: FAKE.token })),
  };
  const scrubbed = scanner.redactRequest(request);
  assert.deepEqual([...scrubbed].sort(), ['w1', 'w2', 'w5', 'w6']);
  assert.equal(request.url, '/v1/collect?email=redacted%40example.invalid');
  assert.deepEqual(request.headers, [['User-Agent', 'tool/1 (redacted@example.invalid)'], ['X-Machine', 'REDACTED-DEVICE-ID']]);
  assert.deepEqual(JSON.parse(zlib.gunzipSync(request.body).toString()), { name: 'Redacted Name', host: 'redacted-host', home: FAKE.home, token: FAKE.token });
  assert.equal(request.bodyChanged, true);

  const clean = { url: '/ok', headers: [['Accept', '*/*']], body: Buffer.from('nothing here') };
  assert.equal(scanner.redactRequest(clean).size, 0);
  assert.equal(clean.bodyChanged, undefined);
});

test('redaction finds every spelling the scanner reads', () => {
  const wires = [
    ...fakeWires(),
    { id: 'w10', kind: 'name', label: 'accented name', labels: [], value: 'Łukasz Núñez', severity: 'high' },
    { id: 'w11', kind: 'email', label: 'tagged email', labels: [], value: 'lu+tag@example.com', severity: 'high' },
    { id: 'w12', kind: 'custom', label: 'watched', labels: [], value: 'CORP\\lu "x" 😀/y', severity: 'high' },
  ];
  const s = new Scanner(wires);
  const personal = (request) => s.scanRequest({ host: 'h.example', category: 'other', headers: [], ...request }).findings.map((f) => f.wire).sort();
  const latin1 = (text) => Buffer.from(text, 'utf8').toString('latin1');
  let seed = 7; // repeatable
  const random = (n) => { seed = (seed * 1103515245 + 12345) % 2147483648; return Math.floor((seed / 2147483648) * n); };
  const percent = (text, plus) => [...Buffer.from(text, 'utf8')].map((b) => {
    const ch = String.fromCharCode(b);
    if (ch === ' ' && plus && random(2)) return '+';
    if (/[A-Za-z0-9.]/.test(ch) && random(3)) return ch;
    const digits = b.toString(16).padStart(2, '0');
    return `%${random(2) ? digits.toUpperCase() : digits}`;
  }).join('');
  const json = (text) => [...JSON.stringify(text).slice(1, -1).matchAll(/\\.|[^\\]/gsu)].map(([part]) => {
    if (part[0] === '\\' || random(3)) return part === '/' && random(2) ? '\\/' : part;
    return part.split('').map((unit) => `\\u${unit.charCodeAt(0).toString(16).padStart(4, '0')}`).join('');
  }).join('');

  const values = { w1: [FAKE.email], w2: [FAKE.name, 'JANE doe'], w5: [FAKE.hostname], w10: ['Łukasz Núñez'], w11: ['lu+tag@example.com'], w12: ['CORP\\lu "x" 😀/y'],
    w6: [FAKE.uuid, FAKE.uuid.toLowerCase(), FAKE.uuid.replace(/-/g, '')], w7: [FAKE.mac, 'A4-83-E7-12-34-56', 'a483e7123456'] };
  for (const [id, spellings] of Object.entries(values)) {
    for (const value of spellings) {
      for (let i = 0; i < 40; i++) {
        const requests = [
          { url: `/x?v=${percent(value, true)}&z=1` },
          { url: `/${percent(value, false)}/x` },
          { url: '/x', headers: [['Referer', `https://a.test/?v=${percent(value, true)}`]] },
          { url: '/x', contentType: 'application/x-www-form-urlencoded', body: Buffer.from(`a=1&v=${percent(value, true)}&z=1`) },
          { url: '/x', contentType: 'application/json', body: Buffer.from(`{"v":"<${json(value)}>"}`) },
          ...(id === 'w12' ? [] : [{ url: '/x', headers: [['User-Agent', latin1(`agent (${value})`)]] }]),
        ];
        for (const given of requests) {
          const request = { headers: [], ...given };
          const sent = JSON.stringify({ ...request, body: request.body && request.body.toString() });
          assert.ok(personal(request).includes(id), `seen: ${sent}`);
          assert.ok(s.redactRequest(request).has(id), `redacted: ${sent}`);
          assert.deepEqual(personal(request), [], `gone: ${sent} -> ${request.url} ${request.body || ''}`);
          if (request.contentType === 'application/json') assert.match(JSON.parse(request.body).v, /^<[\w@. -]+>$/);
          if (request.body && request.contentType !== 'application/json') assert.match(request.body.toString(), /^a=1&v=[\w@%.+-]+&z=1$/);
        }
      }
    }
  }
});

test('redaction leaves alone what only looks like an escape, and "+" where it is just a "+"', () => {
  for (const [contentType, text] of [
    ['application/json', '{"v":"\\\\u004aane Doe"}'], ['application/json', '{"v":"Jane\\\\u0020Doe"}'], ['application/json', '{"v":"Jane+Doe"}'], ['text/plain', 'Jane+Doe'],
  ]) {
    const request = { url: '/', headers: [], contentType, body: Buffer.from(text) };
    assert.equal(scanner.redactRequest(request).size, 0, text);
    assert.equal(request.body.toString(), text);
  }
});

test('redaction stays fast on text made to be awkward', () => {
  const s = new Scanner([...fakeWires(), ...['\\'.repeat(40) + 'x', '%25'.repeat(20) + 'x', '%'.repeat(40) + 'x'].map((value, i) => ({ id: `e${i}`, kind: 'custom', label: 'e', labels: [], value, severity: 'high' }))]);
  for (const unit of ['\\', '%25', '%', '%4aane%20Do', 'jane.do', '\\u006aane', 'a483e712345']) {
    const started = process.hrtime.bigint();
    s.redactText(unit.repeat(Math.ceil(1048576 / unit.length)), true);
    s.mask(`/x?a=${unit.repeat(4000)}`);
    const ms = Number(process.hrtime.bigint() - started) / 1e6;
    assert.ok(ms < 2000, `${unit}: ${ms} ms`);
  }
});

test('mask() hides a value however it is spelled', () => {
  const secret = 'ab/cd+efgh0123456789==';
  const s = new Scanner([...fakeWires(), { id: 'w13', kind: 'secret', label: 'KEY', labels: [], value: secret, severity: 'high' }]);
  assert.equal(s.mask('/Jane+Doe?n=%4aane%20Doe&m=a483e7123456&t=2'), '/‹your name›?n=‹your name›&m=‹MAC address (en0)›&t=2');
  assert.equal(s.mask(`/x?data=${encodeURIComponent(secret)}`), '/x?data=‹secret›');
  const watching = new Scanner([{ id: 'w1', kind: 'custom', label: 'watched value "Zed Quux"', labels: [], value: 'Zed Quux', severity: 'high' }]);
  assert.equal(watching.mask('/x?n=Zed+Quux&m=Zed%20Quux Zed Quux'), '/x?n=‹watched value "Zed Quux"›&m=‹watched value "Zed Quux"› ‹watched value "Zed Quux"›');
});

test('names outside Latin-1 are found in JSON that escapes them', () => {
  const s = new Scanner([{ id: 'w1', kind: 'name', label: 'n', labels: [], value: 'Łukasz', severity: 'high' }]);
  const result = s.scanRequest({ host: 'h.example', category: 'other', url: '/', headers: [], contentType: 'application/json', body: Buffer.from('{"v":"\\u0141ukasz"}') });
  assert.deepEqual(result.findings.map((f) => f.detail), ['$.v']);
});

// --- hardening ---------------------------------------------------------------

const timed = (fn) => {
  const started = process.hrtime.bigint();
  const value = fn();
  return [Number(process.hrtime.bigint() - started) / 1e6, value];
};

test('hostile input cannot stall a scan', () => {
  // Before the token scanner was rewritten, 256 kB of the first of these
  // took 19 seconds, with the proxy frozen for all of it.
  const size = 1024 * 1024;
  const fill = (unit) => unit.repeat(Math.ceil(size / unit.length)).slice(0, size);
  for (const unit of ['eyJ-', 'eyJaaaaaaaaaaaa-', 'sk-', 'AKIA', 'github_pat_', 'hf_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa_', FAKE.email.slice(0, -1)]) {
    const text = fill(unit);
    for (const request of [
      { body: Buffer.from(text), contentType: 'text/plain' },
      { body: Buffer.from(JSON.stringify({ note: text })), contentType: 'application/json' },
      { headers: [['X-Big', text]] },
      { url: `/x?q=${text}` },
    ]) {
      const [ms] = timed(() => scan(request));
      assert.ok(ms < 3000, `${JSON.stringify(unit.slice(0, 16))} in ${Object.keys(request)[0]} took ${ms.toFixed(0)} ms`);
    }
  }
});

test('masking is bounded in time and in what it keeps', () => {
  const size = 1024 * 1024;
  for (const unit of ['token', '&atoken', 'eyJ-', '?password', 'Bearer ']) {
    const [ms, masked] = timed(() => scanner.mask(`/api/x?${unit.repeat(size / unit.length)}`));
    assert.ok(ms < 1000, `mask of ${unit} took ${ms.toFixed(0)} ms`);
    assert.ok(masked.length <= 2049, 'a megabyte-long path is not kept whole');
  }
  const [ms, command] = timed(() => scanner.maskCommand(['tool', '--token', 'x'.repeat(size), `--note=${'eyJ-'.repeat(size / 4)}`, ...Array(500).fill('arg')]));
  assert.ok(ms < 1000, `maskCommand took ${ms.toFixed(0)} ms`);
  assert.ok(command.length <= 2049);
  assert.ok(command.startsWith('tool --token ‹secret›'));
});

test('awkward structures are handled: deep nesting, huge key counts, huge keys, compression bombs', () => {
  const cases = {
    'nested 100,000 deep': { body: Buffer.from('['.repeat(100000) + ']'.repeat(100000)), contentType: 'application/json' },
    '200,000 keys': { category: 'telemetry', body: Buffer.from(JSON.stringify(Object.fromEntries(Array.from({ length: 200000 }, (_, i) => [`k${i}`, `v${i}`])))), contentType: 'application/json' },
    'one 1 MB key': { category: 'telemetry', body: Buffer.from(JSON.stringify({ ['user_id_'.repeat(125000)]: FAKE.email })), contentType: 'application/json' },
    '50,000 query parameters': { url: `/x?${Array.from({ length: 50000 }, (_, i) => `session_id${i}=v`).join('&')}` },
    '64 MB of zeros, gzipped': { body: zlib.gzipSync(Buffer.alloc(64 * 1024 * 1024)), contentEncoding: 'gzip', contentType: 'application/json' },
    'not really gzip': { body: Buffer.concat([Buffer.from([0x1f, 0x8b]), crypto.randomBytes(5000)]), contentEncoding: 'gzip' },
    'random bytes': { body: crypto.randomBytes(300000), contentType: 'application/json' },
  };
  for (const [name, request] of Object.entries(cases)) {
    const [ms, result] = timed(() => scan(request));
    assert.ok(ms < 3000, `${name} took ${ms.toFixed(0)} ms`);
    assert.ok(Array.isArray(result.findings), name);
    assert.ok(JSON.stringify(result).length < 200000, `${name}: the result itself stays small`);
  }
  // The finding inside the oversized key is still reported, under a shortened name.
  const big = scan(cases['one 1 MB key']);
  assert.deepEqual(big.findings.map((f) => f.label), ['your git email']);
  assert.ok(big.findings[0].detail.length <= 80);
});

test('credentials that change on every request are counted together after a while', () => {
  const s = new Scanner(fakeWires());
  const labelsSeen = new Set();
  for (let i = 0; i < 200; i++) {
    const jwt = ['eyJhbGciOiJIUzI1NiJ9', `eyJzdWIiOiIke${String(i).padStart(8, '0')}In0`, crypto.randomBytes(24).toString('base64url')].join('.');
    for (const f of s.scanRequest({ host: 'api.example', category: 'other', url: '/', headers: [['Authorization', `Bearer ${jwt}`]] }).findings) labelsSeen.add(f.label);
  }
  assert.equal(labelsSeen.size, 26, '25 tracked one by one, the rest as one entry');
  assert.ok(labelsSeen.has('JWT (several others)'));
  assert.ok(s._detected.size <= 26);
});

test('an absurd number of secrets is capped rather than turned into a huge table', () => {
  const many = Array.from({ length: 1000 }, (_, i) => ({ id: `s${i}`, kind: 'secret', label: `SECRET_${i} (env)`, value: crypto.randomBytes(24).toString('base64url'), severity: 'high' }));
  const s = new Scanner([...fakeWires(), ...many]);
  assert.equal(s.ignoredSecrets, 601); // 1000 + the one in the fixture, less the 400 kept
  assert.equal(s.wires.filter((w) => w.kind === 'secret').length, 400);
  assert.equal(s.wires.filter((w) => w.kind !== 'secret').length, fakeWires().length - 1, 'identity tripwires are never dropped');
  const hit = s.scanRequest({ host: 'h.example', category: 'other', url: `/x?v=${s.wires.find((w) => w.kind === 'secret').value}`, headers: [] });
  assert.equal(hit.findings.length, 1);
});
