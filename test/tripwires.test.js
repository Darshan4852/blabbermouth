'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { collectTripwires, buildPatterns, base64Fragments, parseDotenv, looksSecret, urlPassword, repoSlug } = require('../src/tripwires');
const { Matcher } = require('../src/matcher');
const { FAKE, fakeWires } = require('./helpers');

const matcher = new Matcher(buildPatterns(fakeWires()));
const hits = (text) => [...matcher.scan(Buffer.from(text))].map(([p]) => `${p.wire.label}:${p.encoding}`).sort();

test('base64 fragments match wherever the value sits inside a longer base64 string', () => {
  for (const needle of ['jane.doe@example.com', 'ab', 'a-longer-secret-value-0123456789', 'Jänë Dœ']) {
    const fragments = base64Fragments(Buffer.from(needle));
    for (let before = 0; before < 7; before++) {
      for (let after = 0; after < 4; after++) {
        const encoded = Buffer.concat([crypto.randomBytes(before), Buffer.from(needle), crypto.randomBytes(after)]).toString('base64');
        if (fragments.length) assert.ok(fragments.some((f) => encoded.includes(f)), `${needle} with ${before} bytes before, ${after} after`);
      }
    }
  }
  assert.deepEqual(base64Fragments(Buffer.from('ab')), [], 'too short to be meaningful');
});

test('an email is recognised plain, in any case, base64-encoded and hashed', () => {
  const sha256 = crypto.createHash('sha256').update(FAKE.email).digest();
  assert.deepEqual(hits(`to: ${FAKE.email.toUpperCase()}`), ['your git email:plain']);
  assert.deepEqual(hits(Buffer.from(`{"user":"${FAKE.email}"}`).toString('base64')), ['your git email:base64']);
  assert.deepEqual(hits(`gravatar/${crypto.createHash('md5').update(FAKE.email).digest('hex')}`), ['your git email:md5']);
  assert.deepEqual(hits(`id=${crypto.createHash('sha1').update(FAKE.email).digest('hex').toUpperCase()}`), ['your git email:sha1']);
  assert.deepEqual(hits(`em=${sha256.toString('hex')}`), ['your git email:sha256']);
  assert.deepEqual(hits(`em=${sha256.toString('base64')}`), ['your git email:sha256']);
  assert.deepEqual(hits(`em=${sha256.toString('base64url')}`), ['your git email:sha256']);
  assert.deepEqual(hits('someone.else@example.com'), []);
});

test('device identifiers are recognised the way telemetry libraries hash them', () => {
  // node-machine-id: sha256 of the lower-cased hardware UUID
  assert.deepEqual(hits(crypto.createHash('sha256').update(FAKE.uuid.toLowerCase()).digest('hex')), ['hardware UUID:sha256']);
  assert.deepEqual(hits(crypto.createHash('md5').update(FAKE.uuid).digest('hex')), ['hardware UUID:md5']);
  assert.deepEqual(hits(`serial ${FAKE.uuid.toLowerCase()}`), ['hardware UUID:plain']);
  // VS Code style: sha256 of the MAC address
  assert.deepEqual(hits(crypto.createHash('sha256').update(FAKE.mac).digest('hex')), ['MAC address (en0):sha256']);
  assert.deepEqual(hits(`mac=${FAKE.mac.toUpperCase().replace(/:/g, '-')}`), ['MAC address (en0):plain']);
  assert.deepEqual(hits(`mac=${FAKE.mac.replace(/:/g, '')}`), ['MAC address (en0):plain']);
  assert.deepEqual(hits(crypto.createHash('sha256').update(FAKE.mac.replace(/:/g, '').toUpperCase()).digest('hex')), ['MAC address (en0):sha256']);
});

test('names, usernames and hostnames need word boundaries; secrets are exact', () => {
  assert.deepEqual(hits(`/Users/${FAKE.username}/code`), ['your OS username:plain', 'your home directory path:plain'].sort());
  assert.deepEqual(hits(`${FAKE.username}son`), []);
  assert.deepEqual(hits(`host=${FAKE.hostname.toUpperCase()}`), ['your hostname:plain']);
  assert.deepEqual(hits(`x${FAKE.token}x`), ['FAKE_API_TOKEN (env):plain']);
  assert.deepEqual(hits(FAKE.token.toUpperCase()), [], 'a secret in the wrong case is a different string');
  assert.deepEqual(hits(Buffer.from(`user:${FAKE.token}`).toString('base64')), ['FAKE_API_TOKEN (env):base64'], 'as in HTTP Basic auth');
});

test('dotenv parsing handles quotes, comments and export', () => {
  assert.deepEqual(parseDotenv('A=1\n# comment\nexport B="two words"\nC=\'x#y\' # trailing\nD=plain # note\n\nbad line\nE='), [
    ['A', '1'], ['B', 'two words'], ['C', 'x#y'], ['D', 'plain'], ['E', ''],
  ]);
});

test('secret detection ignores paths, flags, numbers and short values', () => {
  for (const no of ['true', '12345678901234', '/usr/local/bin/tool', '~/secrets/key.pem', 'https://example.com/a/b/c', 'short', 'aaaaaaaaaaaaaaaa', 'two words here ok']) {
    assert.equal(looksSecret(no), false, no);
  }
  for (const yes of ['tok_live_9f8e7d6c5b4a39281706', 'AbCdEf0123456789xyz', 'wJalrXUtnFEMI/K7MDENG/bPxRfiCY']) assert.equal(looksSecret(yes), true, yes);
  assert.equal(urlPassword('postgres://app:s3cr3t-pa55word@db.internal:5432/app'), 's3cr3t-pa55word');
  assert.equal(urlPassword('https://example.com/'), null);
  assert.equal(urlPassword('redis://:short@h'), null);
});

test('repo slugs come out of every common remote form', () => {
  assert.equal(repoSlug('git@github.com:janedoe/secret-project.git'), 'janedoe/secret-project');
  assert.equal(repoSlug('https://github.com/janedoe/secret-project'), 'janedoe/secret-project');
  assert.equal(repoSlug('https://token@gitlab.com/group/sub/project.git'), 'sub/project');
  assert.equal(repoSlug('ssh://git@example.com:2222/janedoe/secret-project.git/'), 'janedoe/secret-project');
});

test('secrets are collected from the environment and credential files, and nothing else is', async () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'blab-home-'));
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'blab-cwd-'));
  try {
    fs.writeFileSync(path.join(cwd, '.env'), 'DATABASE_URL=postgres://app:db-pa55word-123@db:5432/app\nSTRIPE_SECRET_KEY="rk_test_0123456789abcdefghij"\nDEBUG=true\nPUBLIC_NAME=storefront\n');
    fs.writeFileSync(path.join(cwd, '.env.example'), 'STRIPE_SECRET_KEY=replace-me-with-a-real-key\n');
    fs.writeFileSync(path.join(home, '.npmrc'), '//registry.npmjs.org/:_authToken=npmtok-0123456789abcdef\n//private.example/:_authToken=${NPM_TOKEN}\n');
    fs.writeFileSync(path.join(home, '.netrc'), 'machine api.example.com login jane password netrc-pa55word\n');
    fs.writeFileSync(path.join(home, '.git-credentials'), 'https://jane:gitcred-0123456789@git.example.com\n');
    fs.mkdirSync(path.join(home, '.aws'));
    fs.writeFileSync(path.join(home, '.aws', 'credentials'), '[default]\naws_access_key_id = AKIDEXAMPLE\naws_secret_access_key = awssecret0123456789abcdefABCDEF\n');

    const wires = await collectTripwires({
      cwd,
      home,
      identity: false,
      device: false,
      env: {
        PATH: '/usr/bin', HOME: home, SSH_AUTH_SOCK: '/tmp/agent.sock', TERM_SESSION_ID: 'w0t0p0:ABCDEF0123456789',
        ACME_API_KEY: 'acme-key-0123456789abcdef', GITHUB_TOKEN: 'tok-0123456789abcdefghij', SECRET_FILE: '/run/secrets/thing',
        AWS_ACCESS_KEY_ID: 'AKIDEXAMPLE0000000', OPENAI_BASE_URL: 'https://api.example.com/v1', EMPTY_TOKEN: '', REDIS_URL: 'redis://:redis-pa55word@cache:6379',
      },
      watch: ['Project Nightingale'],
    });
    const byLabel = Object.fromEntries(wires.map((w) => [w.label, w.value]));
    assert.deepEqual(byLabel, {
      'watched value "Project Nightingale"': 'Project Nightingale',
      'ACME_API_KEY (env)': 'acme-key-0123456789abcdef',
      'GITHUB_TOKEN (env)': 'tok-0123456789abcdefghij',
      'password in REDIS_URL (env)': 'redis-pa55word',
      'password in DATABASE_URL (.env)': 'db-pa55word-123',
      'STRIPE_SECRET_KEY (.env)': 'rk_test_0123456789abcdefghij',
      'npm authToken (~/.npmrc)': 'npmtok-0123456789abcdef',
      'password for api.example.com (~/.netrc)': 'netrc-pa55word',
      'git credential for git.example.com (~/.git-credentials)': 'gitcred-0123456789',
      'aws_secret_access_key [default] (~/.aws/credentials)': 'awssecret0123456789abcdefABCDEF',
    });
    assert.ok(wires.every((w) => w.kind === 'secret' || w.kind === 'custom'));
    // Where each one belongs, when the place it was found says so.
    const homes = Object.fromEntries(wires.filter((w) => w.homes).map((w) => [w.label, w.homes[0]]));
    assert.deepEqual(homes, {
      'password in REDIS_URL (env)': 'cache',
      'npm authToken (~/.npmrc)': 'registry.npmjs.org',
      'password for api.example.com (~/.netrc)': 'api.example.com',
      'git credential for git.example.com (~/.git-credentials)': 'git.example.com',
      'aws_secret_access_key [default] (~/.aws/credentials)': 'amazonaws.com',
    });

    const none = await collectTripwires({ cwd, home, identity: false, device: false, secrets: false, env: { ACME_API_KEY: 'acme-key-0123456789abcdef' } });
    assert.deepEqual(none, []);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
    fs.rmSync(cwd, { recursive: true, force: true });
  }
});

test('identity collection works on this machine and produces well-formed tripwires', async () => {
  const wires = await collectTripwires({ secrets: false, env: { PATH: process.env.PATH, HOME: os.homedir() } });
  for (const wire of wires) {
    assert.ok(wire.id && wire.label && wire.value && ['high', 'medium', 'low'].includes(wire.severity), JSON.stringify({ ...wire, value: '…' }));
    assert.ok(!wire.label.includes(wire.value) || wire.kind === 'project', 'labels never contain the value');
  }
  assert.ok(wires.some((w) => w.kind === 'homedir' || w.kind === 'device' || w.kind === 'hostname'), 'at least something about this machine is known');
  assert.doesNotThrow(() => new Matcher(buildPatterns(wires)));
});
