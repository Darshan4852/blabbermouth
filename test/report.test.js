'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { summarize, renderTerminal, renderLine, bytes, duration } = require('../src/report');

let seq = 0;
const record = (fields) => ({
  id: ++seq, t0: 1000 + seq, dur: 5, protocol: 'https', httpVersion: '1.1', method: 'GET', host: 'example.com', port: 443, path: '/',
  status: 200, reqBytes: 100, resBytes: 1000, category: 'other', client: null, inspected: true, findings: [], ids: [], ...fields,
});
const finding = (fields) => ({ wire: 'w1', kind: 'email', label: 'your git email', class: 'leak', severity: 'high', encoding: 'plain', where: 'header', detail: 'user-agent', count: 1, ...fields });

test('verdicts', () => {
  assert.equal(summarize([]).verdict, 'silent');
  assert.equal(summarize([record({})]).verdict, 'tight-lipped');
  assert.equal(summarize([record({ protocol: 'tunnel', inspected: false, note: 'pinned' })]).verdict, 'unseen');
  assert.equal(summarize([record({ host: 'telemetry.vendor.com', category: 'telemetry' })]).verdict, 'chatty');
  assert.equal(summarize([record({ findings: [finding({ kind: 'device', label: 'hardware UUID', severity: 'medium', wire: 'w6' })] })]).verdict, 'chatty');
  assert.equal(summarize([record({ findings: [finding({ kind: 'homedir', label: 'home', severity: 'low', wire: 'w4' })] })]).verdict, 'tight-lipped');
  assert.equal(summarize([record({ findings: [finding()] })]).verdict, 'blabbermouth');
  // Personal data inside an LLM prompt, and credentials used as credentials, are not leaks.
  assert.equal(summarize([record({ category: 'llm', findings: [finding({ class: 'prompt' }), finding({ class: 'credential', kind: 'secret', wire: 'w8' })] })]).verdict, 'tight-lipped');
  // A leak that was stopped does not make the command a blabbermouth.
  assert.equal(summarize([record({ findings: [finding({ redacted: true })] })]).verdict, 'tight-lipped');
  assert.equal(summarize([record({ blocked: true, status: 403, findings: [finding()] })]).verdict, 'tight-lipped');
});

test('the sentence never says nothing went out when something did', () => {
  const prompt = (extra) => finding({ class: 'prompt', where: 'body', ...extra });
  const home = { kind: 'homedir', label: 'your home directory path', severity: 'low', wire: 'w4' };
  const device = { kind: 'device', label: 'hardware UUID', severity: 'medium', wire: 'w6' };
  const llm = { host: 'api.llm.example', category: 'llm' };
  const tracker = { host: 'telemetry.vendor.com', category: 'telemetry' };
  const name = { kind: 'name', label: 'your name', wire: 'w2' };
  const cases = [
    [[record({})], 'tight-lipped', 'nothing personal in 1 request', true],
    [[record({ ...llm, findings: [prompt()] }), record({})], 'tight-lipped', 'your git email was inside AI prompts; nothing else personal in 2 requests', false],
    [[record({ ...llm, findings: [prompt(), prompt(name)] })], 'tight-lipped', 'your git email and your name were inside AI prompts; nothing else personal in 1 request', false],
    [[record({ findings: [finding(home)] }), record({ host: 'b.example', findings: [finding(home)] })], 'tight-lipped', 'your home directory path went to 2 hosts; nothing else personal in 2 requests', false],
    [[record({ ...llm, findings: [prompt()] }), record({ findings: [finding(home)] })], 'tight-lipped', 'your git email was inside AI prompts; your home directory path went to 1 host; nothing else personal in 2 requests', false],
    [[record({ blocked: true, findings: [finding()] })], 'tight-lipped', 'nothing personal got out in 1 request; 1 leak stopped', true],
    [[record({ findings: [finding({ redacted: true }), finding({ ...name, redacted: true })] })], 'tight-lipped', 'nothing personal got out in 1 request; 2 leaks stopped', true],
    [[record({ ...llm, findings: [prompt({ redacted: true })] })], 'tight-lipped', 'nothing personal got out in 1 request; 1 leak stopped', true],
    [[record({ ...llm, findings: [prompt({ redacted: true })] }), record({ ...llm, findings: [prompt()] })], 'tight-lipped', 'your git email was inside AI prompts; nothing else personal in 2 requests', false],
    [[record({ findings: [finding({ ...home, redacted: true })] }), record({ findings: [finding(home)] })], 'tight-lipped', 'your home directory path went to 1 host; nothing else personal in 2 requests', false],
    [[record({}), record({ protocol: 'tunnel', inspected: false, note: 'pinned' })], 'tight-lipped', 'nothing personal in 1 request; 1 connection could not be inspected', false],
    [[record(tracker)], 'chatty', 'talked to 1 telemetry endpoint', false],
    [[record({ ...tracker, blocked: true, findings: [finding()] })], 'chatty', '1 telemetry endpoint blocked; 1 leak stopped', false],
    [[record({ ...tracker, blocked: true }), record({ ...tracker, host: 'stats.vendor.com' })], 'chatty', 'talked to 1 telemetry endpoint; 1 telemetry endpoint blocked', false],
    [[record({ ...tracker, blocked: true }), record(tracker)], 'chatty', 'talked to 1 telemetry endpoint', false],
    [[record({ findings: [finding(device)] })], 'chatty', '1 device identifier went to 1 host', false],
    [[record({ findings: [finding()] }), record({ blocked: true, findings: [finding(name)] })], 'blabbermouth', 'your git email went to 1 host', false],
    [[], 'silent', 'no network traffic went through the proxy', true],
  ];
  for (const [records, verdict, detail, quiet] of cases) {
    const s = summarize(records);
    assert.deepEqual([s.verdict, s.verdictDetail, s.quiet], [verdict, detail, quiet], detail);
  }
});

test('leaks are grouped by what leaked, then by where it went', () => {
  const summary = summarize([
    record({ host: 'a.example', findings: [finding()], client: { name: 'curl', chain: ['curl', 'zsh', 'claude'] } }),
    record({ host: 'a.example', findings: [finding(), finding({ where: 'body', detail: '$.user.email', encoding: 'sha256' })] }),
    record({ host: 'b.example', port: 8443, findings: [finding({ redacted: true })] }),
    record({ host: 'c.example', findings: [finding({ wire: 'w8', kind: 'secret', label: 'API_TOKEN (env)' })] }),
  ]);
  assert.deepEqual(summary.leaks.map((l) => l.label), ['your git email', 'API_TOKEN (env)']);
  const email = summary.leaks[0];
  assert.deepEqual(email.destinations.map((d) => [d.host, d.count, d.active, d.places, d.clients]), [
    ['a.example', 3, true, ['header user-agent', 'body $.user.email (sha256)'], ['curl ← zsh ← claude']],
    ['b.example:8443', 1, false, ['header user-agent'], []],
  ]);
  assert.equal(summary.totals.redacted, 1);
  assert.equal(summary.totals.hosts, 3);
});

test('prompt findings say whether they were redacted', () => {
  const prompt = (fields) => finding({ class: 'prompt', where: 'body', detail: '$.system[].text', ...fields });
  const summary = summarize([
    record({ host: 'api.anthropic.com', category: 'llm', findings: [prompt({ redacted: true }), prompt({ wire: 'w4', kind: 'homedir', label: 'your home directory path', severity: 'low' })] }),
    record({ host: 'api.anthropic.com', category: 'llm', findings: [prompt({ redacted: true })] }),
  ]);
  assert.deepEqual(summary.prompts.map((p) => [p.label, p.count, p.redacted]), [['your git email', 2, true], ['your home directory path', 1, false]]);
  const text = renderTerminal(summary, { color: false });
  assert.match(text, /your git email → api\.anthropic\.com {2}redacted before sending/);
  assert.match(text, /your home directory path → api\.anthropic\.com\n/);
});

test('credentials: one site is fine, several is flagged, and a leak elsewhere is called out', () => {
  const cred = (wire, label) => finding({ wire, label, kind: 'secret', class: 'credential', detail: 'authorization' });
  const summary = summarize([
    record({ host: 'api.github.com', findings: [cred('w1', 'GITHUB_TOKEN (env)')] }),
    record({ host: 'uploads.github.com', findings: [cred('w1', 'GITHUB_TOKEN (env)')] }),
    record({ host: 'api.vendor.io', findings: [cred('w2', 'VENDOR_KEY (env)')] }),
    record({ host: 'evil.example.net', findings: [cred('w2', 'VENDOR_KEY (env)')] }),
    record({ host: 'api.acme.dev', findings: [cred('w3', 'ACME_TOKEN (env)')] }),
    record({ host: 'paste.example.org', findings: [finding({ wire: 'w3', kind: 'secret', label: 'ACME_TOKEN (env)', where: 'body', detail: '$.text' })] }),
  ]);
  const by = Object.fromEntries(summary.credentials.map((c) => [c.label, c]));
  assert.deepEqual([by['GITHUB_TOKEN (env)'].sites, by['GITHUB_TOKEN (env)'].spread], [1, false]);
  assert.deepEqual([by['VENDOR_KEY (env)'].sites, by['VENDOR_KEY (env)'].spread], [2, true]);
  assert.equal(by['ACME_TOKEN (env)'].leaked, true);
  assert.equal(summary.verdict, 'blabbermouth');
});

test('a credential whose owner is unknown is not presented as fine', () => {
  const cred = (fields) => finding({ wire: 'w2', label: 'VENDOR_KEY (env)', kind: 'secret', class: 'credential', detail: 'authorization', ...fields });
  const unknown = summarize([record({ host: 'api.vendor.io', findings: [cred({ verified: false })] })]);
  assert.equal(unknown.verdict, 'tight-lipped');
  assert.equal(unknown.credentials[0].unverified, 1);
  assert.match(unknown.verdictDetail, /1 secret sent where the owner is unknown/);
  const text = renderTerminal(unknown, { color: false, width: 120 });
  assert.ok(text.includes('owner unknown') && !text.includes('only there') && !text.includes('meant to be used'));

  const known = summarize([record({ host: 'api.github.com', findings: [cred({ verified: true })] }), record({ host: 'ghcr.io', findings: [cred({ verified: true })] })]);
  assert.deepEqual([known.credentials[0].unverified, known.credentials[0].spread], [0, false], 'two of its own sites are not a spread');
  assert.ok(renderTerminal(known, { color: false, width: 120 }).includes('only there'));

  const misdirected = summarize([record({ host: 'evil.test', findings: [cred({ class: 'leak', belongs: 'github.com' })] })]);
  assert.equal(misdirected.verdict, 'blabbermouth');
  assert.ok(renderTerminal(misdirected, { color: false, width: 120 }).includes('VENDOR_KEY (env)  belongs to github.com'));
});

test('the terminal report shows every section and never a raw control sequence when colour is off', () => {
  const summary = summarize(
    [
      record({ host: 'docs.example.org', findings: [finding()], client: { name: 'curl', chain: ['curl', 'node'] } }),
      record({ host: 'telemetry.vendor.com', category: 'telemetry', ids: ['machineId'], findings: [finding({ wire: 'w6', kind: 'device', label: 'hardware UUID', severity: 'medium', where: 'body', detail: '$.machineId', encoding: 'sha256' })] }),
      record({ host: 'api.anthropic.com', category: 'llm', findings: [finding({ class: 'prompt', where: 'body', detail: '$.system' }), finding({ wire: 'w8', kind: 'secret', label: 'ANTHROPIC_API_KEY (env)', class: 'credential', detail: 'x-api-key', verified: true })] }),
      record({ host: 'api.github.com', protocol: 'tunnel', method: 'CONNECT', inspected: false, note: 'gh is a Go program', client: { name: 'gh', chain: ['gh'], root: true } }),
      record({ host: 'pinned.example', protocol: 'tunnel', inspected: false, rejected: true, error: 'tool refused the interception certificate', client: { name: 'tool', chain: ['tool'] } }),
    ],
    { command: 'acme deploy --prod', exitCode: 0, durationMs: 65000 },
  );
  const text = renderTerminal(summary, { color: false, width: 120 });
  for (const expected of [
    'acme deploy --prod', 'exit 0', '1m 05s', 'BLABBERMOUTH', 'your git email and 1 device identifier went to 2 hosts',
    'BLABBED', 'header user-agent', 'by curl ← node', 'ALSO REVEALED', 'body $.machineId (sha256)', 'IN PROMPTS', 'CREDENTIALS', 'only there',
    'HOSTS', 'LLM API', 'ids: machineId', 'NOT INSPECTED', 'gh is a Go program', 'tool refused the interception certificate, so its connection to pinned.example failed',
  ]) {
    assert.ok(text.includes(expected), `missing "${expected}" in:\n${text}`);
  }
  assert.ok(!text.includes('\x1b['));
  assert.ok(renderTerminal(summary, { color: true }).includes('\x1b[1;31mBLABBERMOUTH'));
});

test('a program that refuses many hosts gets one warning, not one per host', () => {
  const refused = (host, name) => record({ host, protocol: 'tunnel', inspected: false, rejected: true, client: name ? { name, chain: [name] } : undefined });
  const hosts = ['a.example', 'b.example', 'c.example', 'd.example', 'e.example', 'f.example'];
  const summary = summarize([...hosts.map((h) => refused(h, 'Code Helper')), refused('pinned.example', 'tool'), refused('x.example:8443'), refused('y.example')], { command: 'code' });
  const text = renderTerminal(summary, { color: false, width: 120 });
  assert.equal(text.split('Code Helper refused').length - 1, 1);
  assert.ok(text.includes('Code Helper refused the interception certificate, so its connections to 6 hosts (a.example, b.example, c.example and 3 more) failed.'), text);
  assert.ok(text.includes('watched from the outside for those hosts'));
  assert.ok(text.includes('tool refused the interception certificate, so its connection to pinned.example failed.'));
  assert.ok(text.includes('Use --passthrough x.example,y.example to leave those hosts alone.'), text);
});

test('live lines and number formatting', () => {
  assert.equal(renderLine(record({ method: 'POST', host: 'h.example', path: '/v1/x', reqBytes: 2048, resBytes: 512, client: { name: 'curl' }, findings: [finding()] })),
    'blabbermouth POST h.example/v1/x  200  ↑2.0 kB ↓512 B [curl]  ! your git email in header user-agent');
  assert.match(renderLine(record({ protocol: 'tunnel', inspected: false, status: null })), /TUNNEL example\.com \(not inspected\)/);
  assert.deepEqual([0, 999, 1000, 15300, 2.5e6, 3.2e9].map(bytes), ['0 B', '999 B', '1.0 kB', '15 kB', '2.5 MB', '3.2 GB']);
  assert.deepEqual([5, 1500, 59900, 125000].map(duration), ['5ms', '1.5s', '59.9s', '2m 05s']);
});
