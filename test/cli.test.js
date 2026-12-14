'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { once } = require('node:events');
const { parseArgs, sessionOptions, UsageError } = require('../src/cli');
const { exec, cleanEnv } = require('./helpers');

const BIN = path.join(__dirname, '..', 'bin', 'blabbermouth.js');
const CLIENT = path.join(__dirname, 'fixtures', 'client.js');
const NEEDLE = 'Project Nightingale';
// Nothing about the machine running the tests may influence them.
const ISOLATED = ['--no-identity', '--no-device', '--no-secrets'];

let tmp;
let server;
let base;
const seen = [];
test.before(async () => {
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'blab-cli-'));
  server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      seen.push({ url: req.url, headers: req.headers, body });
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end(`origin saw ${req.url}`);
    });
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  base = `http://127.0.0.1:${server.address().port}`;
});
test.after(() => {
  server.close();
  fs.rmSync(tmp, { recursive: true, force: true });
});

const blab = (args, env = {}) => exec(process.execPath, [BIN, ...args], { env: { BLABBERMOUTH_HOME: path.join(tmp, 'home'), NO_COLOR: '1', ...env } });
const readJson = (name) => JSON.parse(fs.readFileSync(path.join(tmp, name), 'utf8'));

test('argument parsing: options first, then the command with its own flags untouched', () => {
  const { options, rest } = parseArgs(['--redact', '--watch', 'a', '--watch=b', '--json', 'out.json', 'npm', 'install', '--save-dev', '--json']);
  assert.deepEqual(rest, ['npm', 'install', '--save-dev', '--json']);
  assert.deepEqual({ ...options }, { watch: ['a', 'b'], redact: true, json: 'out.json' });
  assert.deepEqual(parseArgs(['--block', '--', '--weird-command', '-x']).rest, ['--weird-command', '-x']);
  assert.throws(() => parseArgs(['--nope']), UsageError);
  assert.throws(() => parseArgs(['--json']), /needs a value/);
  assert.throws(() => sessionOptions({ watch: [], port: 'abc' }), /--port/);
  assert.deepEqual(sessionOptions({ watch: [], allow: 'a.com, *.b.com', 'no-intercept': true }).allow, ['a.com', '*.b.com']);
});

test('help, version and usage errors', async () => {
  assert.match((await blab(['--help'])).stdout, /Usage\n\s+blabbermouth \[options\] -- <command>/);
  assert.match((await blab(['--version'])).stdout, /^\d+\.\d+\.\d+\n$/);
  const bad = await blab(['--definitely-not-an-option']);
  assert.equal(bad.code, 64);
  assert.match(bad.stderr, /unknown option/);
  const missing = await blab([...ISOLATED, '--', 'this-command-does-not-exist-anywhere']);
  assert.equal(missing.code, 127);
  assert.match(missing.stderr, /command not found/);
});

test('a watched command runs normally, and its traffic is reported', async () => {
  const result = await blab([...ISOLATED, '--watch', NEEDLE, '--json', path.join(tmp, 'run.json'), '--', process.execPath, CLIENT, `${base}/notify?topic=${encodeURIComponent(NEEDLE)}`, `${base}/plain`], { CLIENT_EXIT: '7' });
  assert.equal(result.code, 7, 'the exit status of the command is passed through');
  assert.match(result.stdout, /200 origin saw \/notify/);
  assert.match(result.stderr, /watching .* \(1 tripwire armed\)/);
  assert.match(result.stderr, /BLABBERMOUTH {2}watched value "Project Nightingale" went to 1 host/);
  assert.match(result.stderr, /URL \?topic/);

  const { summary, records } = readJson('run.json');
  assert.equal(summary.verdict, 'blabbermouth');
  assert.equal(summary.exitCode, 7);
  assert.equal(summary.totals.requests, 2);
  assert.equal(records[0].path, '/notify?topic=‹watched value "Project Nightingale"›');
  assert.equal(records[0].client.name, path.basename(process.execPath));
  assert.ok(!JSON.stringify(records).includes('Nightingale%20') && !/topic=Project/.test(JSON.stringify(records)), 'the watched value is not copied into the record');
});

test('--fail-on-leak turns a leak into exit status 3, and only a leak', async () => {
  const leaky = await blab([...ISOLATED, '--quiet', '--no-save', '--fail-on-leak', '--watch', NEEDLE, '--', process.execPath, CLIENT, `${base}/x?q=${encodeURIComponent(NEEDLE)}`]);
  assert.equal(leaky.code, 3);
  // Node 22 prints a warning of its own when fetch() is sent through a proxy.
  assert.equal(leaky.stderr.replace(/^\(node:\d+\) \[UNDICI-EHPA\].*\n\(Use .*\n/, ''), '');
  const clean = await blab([...ISOLATED, '--quiet', '--no-save', '--fail-on-leak', '--watch', NEEDLE, '--', process.execPath, CLIENT, `${base}/x?q=nothing`]);
  assert.equal(clean.code, 0);
});

test('--block stops the request; --redact rewrites it; --deny refuses the host', async () => {
  const before = seen.length;
  const blocked = await blab([...ISOLATED, '--no-save', '--block', '--watch', NEEDLE, '--', process.execPath, CLIENT, `${base}/x`], { CLIENT_UA: `agent (${NEEDLE})` });
  assert.match(blocked.stdout, /^403 blabbermouth blocked this request: request would leak watched value/);
  assert.equal(seen.length, before, 'nothing reached the origin');
  assert.match(blocked.stderr, /TIGHT-LIPPED/);
  assert.match(blocked.stderr, /1 blocked/);

  const redacted = await blab([...ISOLATED, '--no-save', '--redact', '--watch', NEEDLE, '--', process.execPath, CLIENT, `${base}/y`], { CLIENT_UA: `agent (${NEEDLE})`, CLIENT_METHOD: 'POST', CLIENT_BODY: JSON.stringify({ about: NEEDLE }) });
  assert.match(redacted.stdout, /^200 /);
  const last = seen[seen.length - 1];
  assert.equal(last.headers['user-agent'], 'agent (REDACTED)');
  assert.deepEqual(JSON.parse(last.body), { about: 'REDACTED' });
  assert.match(redacted.stderr, /redacted before sending/);

  const denied = await blab([...ISOLATED, '--no-save', '--deny', '127.0.0.1', '--', process.execPath, CLIENT, `${base}/z`]);
  assert.match(denied.stdout, /^403 blabbermouth blocked this request: host 127\.0\.0\.1 is on the deny list/);
});

test('--live prints each request, and the HTML and HAR exports are written', async () => {
  const result = await blab([...ISOLATED, '--no-save', '--live', '--html', path.join(tmp, 'run.html'), '--har', path.join(tmp, 'run.har'), '--watch', NEEDLE, '--', process.execPath, CLIENT, `${base}/live?a=${encodeURIComponent(NEEDLE)}&token=abc123`]);
  assert.match(result.stderr, /blabbermouth GET 127\.0\.0\.1:\d+\/live\?a=‹watched value "Project Nightingale"›&token=‹secret› {2}200/);
  const html = fs.readFileSync(path.join(tmp, 'run.html'), 'utf8');
  assert.match(html, /^<!doctype html>/);
  assert.ok(html.includes('"verdict":"blabbermouth"'));
  assert.ok(!html.includes('abc123') && !/a=Project/.test(html), 'neither the secret nor the watched value is in the report');
  assert.ok(!/<script[^>]+src=|<link[^>]+href=|https?:\/\/(?!127\.0\.0\.1)/.test(html.replace(/"records":.*?<\/script>/s, '').replace("'http://www.w3.org/2000/svg'", '')), 'the report loads nothing from the network');
  const har = readJson('run.har');
  assert.equal(har.log.version, '1.2');
  assert.equal(har.log.entries.length, 1);
  assert.match(har.log.entries[0].request.url, /^http:\/\/127\.0\.0\.1:\d+\/live\?a=/);
});

test('runs are saved, and `last` shows the previous one again', async () => {
  const home = path.join(tmp, 'home-last');
  await blab([...ISOLATED, '--quiet', '--', process.execPath, CLIENT, `${base}/saved`], { BLABBERMOUTH_HOME: home });
  const files = fs.readdirSync(path.join(home, 'runs'));
  assert.equal(files.length, 1);
  const stored = fs.readFileSync(path.join(home, 'runs', files[0]), 'utf8');
  assert.ok(!stored.includes('user-agent'), 'no headers are stored');
  const last = await blab(['last'], { BLABBERMOUTH_HOME: home });
  assert.match(last.stdout, /TIGHT-LIPPED {2}nothing personal in 1 request/);
  assert.match((await blab(['last'], { BLABBERMOUTH_HOME: path.join(tmp, 'empty-home') })).stderr, /no saved run yet/);

  // Options after the subcommand, as the help shows them, belong to blabbermouth.
  const html = path.join(tmp, 'last-after.html');
  const after = await blab(['last', '--html', html], { BLABBERMOUTH_HOME: home });
  assert.equal(after.code, 0);
  assert.match(after.stdout, /TIGHT-LIPPED/);
  assert.ok(fs.readFileSync(html, 'utf8').includes('<html'), 'the report was written');
  assert.equal(fs.readdirSync(path.join(home, 'runs')).length, 1, 'nothing ran, so nothing new was saved');
  assert.match((await blab(['last', '--bogus'], { BLABBERMOUTH_HOME: home })).stderr, /unknown option --bogus/);
  assert.match((await blab(['runs', '--no-color'], { BLABBERMOUTH_HOME: home })).stdout, /^\s+1 {2}/);
});

test('a subcommand reads its own options; anything else is still the command', () => {
  assert.deepEqual(parseArgs(['last', '--json', 'out.json']).rest, ['last']);
  assert.equal(parseArgs(['last', '--json', 'out.json']).options.json, 'out.json');
  assert.deepEqual(parseArgs(['delete', '2', '--yes']).rest, ['delete', '2']);
  assert.equal(parseArgs(['delete', '2', '--yes']).options.yes, true);
  assert.deepEqual(parseArgs(['proxy', '--port', '8080']).rest, ['proxy']);
  assert.equal(parseArgs(['proxy', '--port', '8080']).options.port, '8080');
  assert.deepEqual(parseArgs(['curl', '--json', 'x']).rest, ['curl', '--json', 'x']);
  assert.deepEqual(parseArgs(['--', 'last', '--json', 'x']).rest, ['last', '--json', 'x']);
  assert.equal(parseArgs(['--', 'last']).explicit, true);
});

test('`tripwires` lists what is watched without revealing it', async () => {
  const result = await blab(['--no-identity', '--no-device', 'tripwires'], { ACME_DEPLOY_TOKEN: 'tok-0123456789-abcdefghij' });
  assert.match(result.stdout, /ACME_DEPLOY_TOKEN \(env\)\s+•+ \(25 characters\)/);
  assert.ok(!result.stdout.includes('tok-0123456789'));
});

test('the demo finds what the pretend tool leaks, without touching the network', async () => {
  const result = await blab(['--no-identity', '--no-device', '--json', path.join(tmp, 'demo.json'), 'demo']);
  assert.equal(result.code, 0);
  assert.match(result.stdout, /✓ looking up the error online|· looking up the error online/);
  const { summary } = readJson('demo.json');
  assert.equal(summary.verdict, 'blabbermouth');
  assert.equal(summary.command, 'acme deploy');
  const leaked = summary.leaks.map((l) => l.label.replace(/ #.*/, ''));
  for (const expected of ['ACME_TOKEN (env)', 'STRIPE_KEY (env)', 'AWS access key ID']) assert.ok(leaked.includes(expected), `${expected} in ${leaked}`);
  const creds = Object.fromEntries(summary.credentials.map((c) => [c.label, c]));
  assert.equal(creds['ANTHROPIC_API_KEY (env)'].leaked, false);
  assert.equal(creds['ACME_TOKEN (env)'].leaked, true);
  assert.ok(summary.hosts.length >= 5);
  assert.ok(summary.hosts.every((h) => h.errors === 0), 'every pretend host answered, locally');
  assert.equal(summary.hosts.find((h) => h.host === 'api.anthropic.com').category, 'llm');
});

test('a command killed by a signal is reported as such', async () => {
  const child = spawn(process.execPath, [BIN, ...ISOLATED, '--no-save', '--', process.execPath, '-e', 'setTimeout(() => {}, 30000); console.log("ready")'], {
    env: { ...cleanEnv(), NO_COLOR: '1', BLABBERMOUTH_HOME: path.join(tmp, 'home') },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let stderr = '';
  child.stderr.on('data', (c) => (stderr += c));
  await once(child.stdout, 'data');
  child.kill('SIGTERM'); // delivered to blabbermouth, which passes it on
  const [code] = await once(child, 'exit');
  assert.equal(code, 143);
  assert.match(stderr, /killed by SIGTERM/);
  assert.match(stderr, /SILENT/);
});
