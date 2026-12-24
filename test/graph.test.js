'use strict';
// The report's pictures: where it went (a graph) and when (a timeline).
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { layoutGraph, layoutTimeline, stateOfMessage } = require('../src/page-graph');
const { renderPage } = require('../src/page');
const { exec } = require('./helpers');
const { runPage } = require('./fake-dom');

const BIN = path.join(__dirname, '..', 'bin', 'blabbermouth.js');
const stop = (host, state, sent, requests = 1, blocked = 0) => ({ host, state, sent, requests, blocked });
const inside = (g, x, y) => x >= 0 && x <= g.width && y >= 0 && y <= g.height;

test('graph: every server is a node inside the picture, worst first', () => {
  const stops = [stop('a.example', 'leaked', 900), stop('b.example', 'ident', 300, 4), stop('c.example', 'clean', 50)];
  for (const narrow of [false, true]) {
    const g = layoutGraph(stops, { narrow });
    assert.deepEqual(g.nodes.map((n) => n.host), ['a.example', 'b.example', 'c.example']);
    assert.ok(inside(g, g.me.x, g.me.y));
    for (const n of g.nodes) {
      assert.ok(inside(g, n.x - n.r, n.y - n.r) && inside(g, n.x + n.r, n.y + n.r), `${n.host} fits (${narrow ? 'phone' : 'wide'})`);
      assert.match(n.d, /^M[\d.]+ [\d.]+ [LC]/);
    }
    // No two servers sit on top of each other.
    for (const [i, n] of g.nodes.entries()) for (const m of g.nodes.slice(i + 1)) assert.ok(Math.hypot(n.x - m.x, n.y - m.y) > n.r + m.r, `${n.host} and ${m.host}`);
  }
});

test('graph: a thicker line carried more, a bigger dot sent more messages', () => {
  const g = layoutGraph([stop('big.example', 'leaked', 50000, 1), stop('mid.example', 'leaked', 500, 9), stop('small.example', 'leaked', 5, 1)]);
  const [big, mid, small] = g.nodes;
  assert.ok(big.w > mid.w && mid.w > small.w);
  assert.ok(small.w >= 2, 'a small leak still shows');
  assert.ok(mid.r > big.r && big.r === small.r);
});

test('graph: a stopped message ends at a wall short of the server', () => {
  for (const narrow of [false, true]) {
    const g = layoutGraph([stop('blocked.example', 'stopped', 0, 2, 2), stop('open.example', 'leaked', 10)], { narrow });
    const [blocked, open] = g.nodes;
    assert.ok(blocked.wall && !open.wall);
    assert.ok(blocked.w >= 5, 'the line to the wall shows though nothing was sent');
    const end = (n) => n.d.match(/-?[\d.]+/g).slice(-2).map(Number);
    const gap = (n) => { const [x, y] = end(n); return Math.hypot(n.x - x, n.y - y) - n.r; };
    assert.ok(gap(blocked) > 20, 'stops well before the server');
    assert.ok(gap(open) < 1, 'reaches the server');
  }
});

test('graph: past twelve servers, the rest share one node that leads to the server list', () => {
  const stops = Array.from({ length: 15 }, (_, i) => stop(`s${i}.example`, i < 3 ? 'leaked' : 'clean', 100 + i, 2));
  const g = layoutGraph(stops);
  assert.equal(g.nodes.length, 12);
  const rest = g.nodes[11];
  assert.equal(rest.host, null);
  assert.equal(rest.more, 4);
  assert.equal(rest.label, '4 more servers');
  assert.equal(rest.sent, stops.slice(11).reduce((n, s) => n + s.sent, 0));
  assert.equal(layoutGraph(stops.slice(0, 12)).nodes.length, 12, 'exactly twelve need no extra node');
});

test('graph: a long name keeps both ends, so two servers still read apart', () => {
  const g = layoutGraph([stop('telemetry.some-long-company-name.example', 'ident', 9), stop('registry.some-long-company-name.example', 'clean', 9)], { narrow: true });
  const [a, b] = g.nodes.map((n) => n.label);
  assert.ok(a.length <= 23 && b.length <= 23);
  assert.ok(a.startsWith('telemetry') && b.startsWith('registry') && a.endsWith('.example'));
  assert.equal(layoutGraph([]).nodes.length, 0);
});

test('timeline: one row per server, dots in time order, nothing for fewer than two messages', () => {
  const messages = [
    { id: 1, host: 'a.example', t0: 1000, state: 'clean' },
    { id: 2, host: 'b.example', t0: 1500, state: 'leaked' },
    { id: 3, host: 'a.example', t0: 3000, state: 'stopped' },
    { id: 4, host: 'c.example', t0: undefined, state: 'clean' },
  ];
  for (const narrow of [false, true]) {
    const t = layoutTimeline(messages, ['b.example', 'a.example'], { narrow });
    assert.deepEqual(t.lanes.map((l) => l.host), ['b.example', 'a.example']);
    assert.equal(t.span, 2000);
    assert.equal(t.dots.length, 3, 'a message with no time is left out');
    const [one, two, three] = t.dots;
    assert.ok(one.x < two.x && two.x < three.x);
    assert.equal(one.x, t.left);
    assert.equal(three.x, t.width - t.right);
    assert.equal(one.y, three.y, 'same server, same row');
    assert.equal(two.y, t.lanes[0].y);
    assert.deepEqual(t.ticks.map((x) => x.at), [0, 1000, 2000]);
    for (const d of t.dots) assert.ok(d.y < t.axis && t.axis < t.height);
  }
  assert.equal(layoutTimeline(messages.slice(0, 1), []), null);
  const many = Array.from({ length: 12 }, (_, i) => ({ id: i, host: `s${i}.example`, t0: i * 10, state: 'clean' }));
  const t = layoutTimeline(many, [], { lanes: 8 });
  assert.equal(t.lanes.length, 8);
  assert.equal(t.lanes[7].label, '5 other servers');
});

test('timeline: each message takes the colour of the worst thing in it', () => {
  const f = (cls, severity, more = {}) => ({ class: cls, severity, ...more });
  assert.equal(stateOfMessage({ findings: [f('leak', 'high'), f('leak', 'low')] }), 'leaked');
  assert.equal(stateOfMessage({ findings: [f('leak', 'medium')] }), 'ident');
  assert.equal(stateOfMessage({ findings: [f('prompt', 'high')] }), 'prompt');
  assert.equal(stateOfMessage({ findings: [f('leak', 'low')] }), 'minor');
  assert.equal(stateOfMessage({ findings: [f('credential', 'high', { verified: false })] }), 'key');
  assert.equal(stateOfMessage({ blocked: true, findings: [f('leak', 'high')] }), 'stopped');
  assert.equal(stateOfMessage({ findings: [f('leak', 'high', { redacted: true })] }), 'stopped');
  assert.equal(stateOfMessage({ inspected: false, findings: [] }), 'dark');
  assert.equal(stateOfMessage({ findings: [] }), 'clean');
});

test('the pictures are sent as text and use nothing from outside themselves', () => {
  for (const fn of [layoutGraph, layoutTimeline, stateOfMessage]) {
    // Run each copy on its own, as the browser does.
    const copy = new Function(`return (${fn.toString()})`)();
    assert.equal(typeof copy, 'function');
  }
  assert.ok(layoutGraph.toString().length > 200);
  const copy = new Function(`return (${layoutGraph.toString()})`)();
  assert.deepEqual(copy([stop('a.example', 'leaked', 9)]), layoutGraph([stop('a.example', 'leaked', 9)]));
  const page = renderPage({ summary: null, server: true });
  assert.ok(page.includes('function layoutGraph') && page.includes('function layoutTimeline') && page.includes('function stateOfMessage'));
});

test('the demo report draws both pictures, wide and on a phone, and every server can be opened from them', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'blab-graph-'));
  const file = path.join(tmp, 'demo.html');
  const result = await exec(process.execPath, [BIN, '--no-identity', '--no-device', '--html', file, 'demo'], { env: { BLABBERMOUTH_HOME: path.join(tmp, 'home'), NO_COLOR: '1' } });
  assert.ok(fs.existsSync(file), result.stderr);
  const html = fs.readFileSync(file, 'utf8');
  for (const [width, narrow] of [[1280, false], [380, true]]) {
    const { document, resize } = runPage(html, { width });
    const graph = document.querySelector('svg.graph');
    assert.ok(graph, 'graph drawn');
    assert.equal(graph.classList.contains('narrow'), narrow);
    const nodes = document.querySelectorAll('g.gnode');
    assert.ok(nodes.length >= 4, `${nodes.length} servers`);
    assert.ok(nodes.some((n) => n.classList.contains('leaked')), 'the leaks are red');
    for (const n of nodes) {
      assert.equal(n.getAttribute('role'), 'button');
      assert.equal(n.getAttribute('tabindex'), '0');
      assert.match(n.getAttribute('aria-label'), /sent/);
    }
    assert.equal(document.querySelectorAll('g.gedge').length, nodes.length);
    assert.ok(document.querySelector('svg.timeline'), 'timeline drawn');
    assert.ok(document.querySelectorAll('circle.dot').length >= nodes.length);
    assert.ok(document.querySelector('ul.gkey').textContent.includes('Leaked'));
    // Choosing a server opens it on the servers page.
    const host = nodes[0].getAttribute('aria-label').split(':')[0];
    nodes[0].dispatch('keydown', { key: 'Enter' });
    assert.equal(document.getElementById('page-servers').hidden, false);
    assert.ok(document.querySelectorAll('.stop').some((s) => s.dataset.host === host));
    // Turning the phone redraws the graph for the new width.
    const again = runPage(html, { width });
    again.resize(narrow ? 1280 : 380);
    assert.equal(again.document.querySelector('svg.graph').classList.contains('narrow'), !narrow);
    resize(width);
  }
  // Still one page that loads nothing.
  assert.ok(!/<(script|link|img|iframe)[^>]+(src|href)=["']?https?:/i.test(html));
  fs.rmSync(tmp, { recursive: true, force: true });
});

test('a run that sent nothing has no pictures, and the page still works', () => {
  const { summarize } = require('../src/report');
  const html = renderPage({ summary: summarize([], { command: 'true', version: 'x' }) });
  const { document } = runPage(html);
  assert.equal(document.querySelector('svg.graph'), null);
  assert.equal(document.querySelector('svg.timeline'), null);
  assert.ok(document.getElementById('page-overview').textContent.includes('did not use the network'));
});
