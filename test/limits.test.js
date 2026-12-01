'use strict';
// What keeps a long session bounded, and what keeps one bug from ending it.

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { execFile } = require('node:child_process');

const { EphemeralCA } = require('../src/ca');
const { Aggregator } = require('../src/report');
const { startOrigin, startProxy, h1 } = require('./helpers');

let seq = 0;
const record = (fields) => ({
  id: ++seq, t0: 1000 + seq, dur: 5, protocol: 'https', httpVersion: '1.1', method: 'GET', host: 'example.com', port: 443, path: '/',
  status: 200, reqBytes: 100, resBytes: 1000, category: 'other', client: null, inspected: true, findings: [], ids: [], ...fields,
});
const leak = (fields) => ({ wire: 'w1', kind: 'email', label: 'your git email', class: 'leak', severity: 'high', encoding: 'plain', where: 'header', detail: 'user-agent', count: 1, ...fields });

test('the aggregator keeps exact totals while capping how many hosts it names', () => {
  const agg = new Aggregator({ maxHosts: 10, maxDestinations: 3 });
  for (let k = 0; k < 1000; k++) agg.add(record({ host: `h${k}.example`, findings: [leak()] }));
  const summary = agg.result({});
  assert.equal(summary.totals.requests, 1000, 'every request is counted');
  assert.equal(summary.totals.sent, 100000);
  assert.equal(summary.hosts.length, 11, 'ten named hosts and one bucket for the rest');
  const other = summary.hosts.find((h) => h.host === '(other hosts)');
  assert.equal(other.requests, 990);
  assert.equal(summary.leaks.length, 1);
  assert.equal(summary.leaks[0].destinations.length, 4, 'three named destinations and one bucket');
  assert.equal(summary.leaks[0].destinations.reduce((n, d) => n + d.count, 0), 1000, 'no leak goes uncounted');
});

test('the CA keeps a bounded number of certificates, most recently used first', () => {
  const ca = new EphemeralCA({ maxContexts: 4 });
  const first = ca.contextFor('a.example');
  for (const host of ['b.example', 'c.example', 'd.example']) ca.contextFor(host);
  assert.equal(ca.contextFor('A.EXAMPLE'), first, 'cached, and host names are case-insensitive');
  ca.contextFor('e.example'); // evicts b, the least recently used
  assert.equal(ca._contexts.size, 4);
  assert.ok(ca._contexts.has('a.example'));
  assert.ok(!ca._contexts.has('b.example'));
});

test('the proxy keeps the most recent requests in detail and counts the ones it let go', async () => {
  const origin = await startOrigin();
  const proxy = await startProxy(origin, { maxRecords: 20 });
  const finished = [];
  proxy.on('record', (r) => finished.push(r.id));
  try {
    for (let k = 0; k < 60; k++) {
      const res = await h1(proxy, `http://plain.example.test/echo?n=${k}`);
      assert.equal(res.status, 200);
    }
    assert.equal(finished.length, 60, 'every request is reported as it finishes');
    assert.ok(proxy.records.length <= 25, `at most 25 kept, got ${proxy.records.length}`);
    assert.equal(proxy.records.length + proxy.droppedRecords, 60);
    assert.equal(proxy.records.at(-1).id, finished.at(-1), 'the newest are the ones kept');
  } finally {
    await proxy.close();
    await origin.close();
  }
});

test('a failure while handling one request costs that request, not the proxy', async () => {
  const origin = await startOrigin();
  const proxy = await startProxy(origin);
  const errors = [];
  proxy.on('internal-error', (err) => errors.push(err.message));
  const original = proxy._onRequest;
  let failNext = 2;
  proxy._onRequest = function (req, res) {
    if (failNext-- === 2) throw new Error('synchronous bug');
    if (failNext === 0) return Promise.reject(new Error('asynchronous bug'));
    return original.call(this, req, res);
  };
  try {
    await assert.rejects(h1(proxy, 'http://plain.example.test/echo'));
    await assert.rejects(h1(proxy, 'http://plain.example.test/echo'));
    assert.equal((await h1(proxy, 'http://plain.example.test/echo')).status, 200);
    assert.deepEqual(errors, ['synchronous bug', 'asynchronous bug']);
    assert.equal(proxy.internalErrors, 2);
  } finally {
    await proxy.close();
    await origin.close();
  }
});

test('nonsense CONNECT targets are refused without dialling anything', async () => {
  const net = require('node:net');
  const origin = await startOrigin();
  const proxy = await startProxy(origin, { connectOverride: null });
  try {
    for (const target of ['host:99999', 'host:0', ':443', '[::1]:70000', `${'a'.repeat(300)}:443`, 'user@host:443', 'host:443:443']) {
      const reply = await new Promise((resolve) => {
        const s = net.connect(proxy.port, '127.0.0.1', () => s.write(`CONNECT ${target} HTTP/1.1\r\n\r\n`));
        let text = '';
        s.on('data', (d) => (text += d));
        s.on('close', () => resolve(text));
        s.on('error', () => {});
      });
      assert.match(reply, /^HTTP\/1\.1 400 /, `${target.slice(0, 20)} is refused`);
    }
    assert.equal(proxy.internalErrors, 0);
  } finally {
    await proxy.close();
    await origin.close();
  }
});

test('during a session, an unexpected error is counted and survived', async () => {
  const run = path.join(__dirname, '..', 'src', 'run.js');
  const script = `
    const { installSafetyNet } = require(${JSON.stringify(run)});
    const session = { internal: { errors: 0 } };
    const lines = [];
    const remove = installSafetyNet(session, { write: (t) => lines.push(t) });
    setTimeout(() => { throw new Error('boom'); }, 5);
    Promise.reject(new Error('rejected'));
    setTimeout(() => {
      remove();
      process.stdout.write(JSON.stringify({ errors: session.internal.errors, lines: lines.length, first: lines[0] }));
    }, 50);
  `;
  const out = await new Promise((resolve, reject) => {
    execFile(process.execPath, ['-e', script], (err, stdout) => (err ? reject(err) : resolve(JSON.parse(stdout))));
  });
  assert.equal(out.errors, 2);
  assert.equal(out.lines, 1, 'mentioned once, not once per error');
  assert.match(out.first, /internal error \(carrying on/);
});

test('an HTTP/2 client connection with nothing in flight is closed after the idle time', async () => {
  const { tlsTunnel } = require('./helpers');
  const origin = await startOrigin();
  const proxy = await startProxy(origin, { h2IdleMs: 300 });
  try {
    // A client that speaks HTTP/2 and then sends a frame it never finishes:
    // the session keeps waiting for the rest, and would never notice the
    // client going away.
    const secure = await tlsTunnel(proxy, 'idle.example.test', 443, { alpn: ['h2'] });
    secure.on('error', () => {});
    secure.on('data', () => {});
    secure.write(Buffer.concat([Buffer.from('PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'), Buffer.from('000000040000000000', 'hex'), Buffer.from('0008000600000000000102', 'hex')]));
    const closed = await new Promise((resolve) => {
      const timer = setTimeout(() => resolve(false), 3000);
      secure.once('close', () => {
        clearTimeout(timer);
        resolve(true);
      });
    });
    assert.ok(closed, 'the proxy closed the idle connection');
    const deadline = Date.now() + 2000;
    while (proxy._sockets.size && Date.now() < deadline) await new Promise((r) => setTimeout(r, 20));
    assert.equal(proxy._sockets.size, 0);
  } finally {
    await proxy.close();
    await origin.close();
  }
});
