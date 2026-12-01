'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { findTokens } = require('../src/tokens');

const types = (text) => findTokens(text).map((t) => `${t.type}:${text.slice(t.start, t.end)}`);

// The regular expressions this scanner replaced. They are slow on hostile
// input (see the timing test below) but they are a precise statement of what
// should match, so they serve as the reference on ordinary input.
const REFERENCE = [
  ['GitHub token', /\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b/g],
  ['Anthropic OAuth token', /\bsk-ant-o[a-z]{2}\d*-[A-Za-z0-9_-]{24,}/g],
  ['Anthropic API key', /\bsk-ant-(?!o[a-z]{2}\d*-)[A-Za-z0-9_-]{24,}/g],
  ['OpenAI API key', /\bsk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,}/g],
  ['AWS access key ID', /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g],
  ['Slack token', /\bxox[abeoprs]-[A-Za-z0-9-]{10,}/g],
  ['Google API key', /\bAIza[0-9A-Za-z_-]{35}\b/g],
  ['npm token', /\bnpm_[A-Za-z0-9]{36}\b/g],
  ['GitLab token', /\bglpat-[A-Za-z0-9_-]{20,}/g],
  ['Stripe secret key', /\b[sr]k_live_[0-9a-zA-Z]{24,}/g],
  ['Hugging Face token', /\bhf_[A-Za-z0-9]{30,}\b/g],
  ['private key', /-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----/g],
  ['JWT', /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g],
];
function reference(text) {
  const found = [];
  for (const [type, re] of REFERENCE) {
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(text))) found.push({ type, start: m.index, end: m.index + m[0].length });
  }
  return found.sort((a, b) => a.start - b.start).map((t) => `${t.type}:${text.slice(t.start, t.end)}`);
}

const A = (n, ch = 'a') => ch.repeat(n);

test('each credential format is recognised, with its exact extent', () => {
  const samples = [
    ['GitHub token', `ghp_${A(36, 'X')}`],
    ['GitHub token', `ghs_${A(40, '9')}`],
    ['GitHub token', `github_pat_${A(22)}_${A(59, 'Z')}`],
    ['Anthropic OAuth token', `sk-ant-oat01-${A(30, 'q')}_-x`],
    ['Anthropic API key', `sk-ant-api03-${A(30, 'q')}`],
    ['OpenAI API key', `sk-${A(40, 'k')}`],
    ['OpenAI API key', `sk-proj-${A(32, 'k')}`],
    ['AWS access key ID', `AKIA${A(16, 'B')}`],
    ['AWS access key ID', `ASIA${'0123456789ABCDEF'}`],
    ['Slack token', 'xoxb-1234567890-abcdefghij'],
    ['Google API key', `AIza${A(35, 'g')}`],
    ['npm token', `npm_${A(36, 'n')}`],
    ['GitLab token', `glpat-${A(20, 'L')}`],
    ['Stripe secret key', `sk_live_${A(24, 's')}`],
    ['Stripe secret key', `rk_live_${A(30, 'r')}`],
    ['Hugging Face token', `hf_${A(34, 'h')}`],
    ['private key', '-----BEGIN PRIVATE KEY-----'],
    ['private key', '-----BEGIN OPENSSH PRIVATE KEY-----'],
    ['JWT', `eyJ${A(12, 'h')}.eyJ${A(20, 'p')}.${A(43, 's')}`],
  ];
  for (const [type, token] of samples) {
    for (const [before, after] of [['', ''], ['token: "', '"'], ['X=', '\n'], ['(', ')'], ['Bearer ', ' trailing']]) {
      const text = `${before}${token}${after}`;
      assert.deepEqual(types(text), [`${type}:${token}`], JSON.stringify(text));
    }
  }
});

test('near misses are not reported', () => {
  for (const text of [
    `ghp_${A(35, 'X')}`, // one short
    `ghp_${A(256, 'X')}`, // too long to be one
    `ghp_${A(36, 'X')}_more`, // runs straight on into something else
    `xghp_${A(36, 'X')}`, // not at the start of a word
    `AKIA${A(15, 'B')}`,
    `AKIA${A(17, 'B')}`,
    `AKIA${A(16, 'B')}lowercase`,
    `sk-${A(31, 'k')}`,
    'sk-ant-short',
    `sk-ant-oat01-${A(10, 'q')}`,
    `npm_${A(35, 'n')}`,
    `npm_${A(37, 'n')}`,
    `hf_${A(29, 'h')}`,
    `hf_${A(34, 'h')}_x`,
    `AIza${A(34, 'g')}`,
    `eyJ${A(12, 'h')}.eyJ${A(20, 'p')}`, // two parts only
    `eyJ${A(5, 'h')}.eyJ${A(20, 'p')}.${A(43, 's')}`, // first part too short
    '-----BEGIN PUBLIC KEY-----',
    '-----BEGIN CERTIFICATE-----',
    'The skeleton key is in the task-force folder; ask-me-later.',
  ]) {
    assert.deepEqual(types(text), [], JSON.stringify(text.slice(0, 60)));
  }
});

test('several tokens in one text come back in order and do not overlap', () => {
  const text = `export GH=ghp_${A(36, 'X')} AWS=AKIA${A(16, 'B')}\nauth: eyJ${A(12, 'h')}.eyJ${A(20, 'p')}.${A(43, 's')}\n-----BEGIN RSA PRIVATE KEY-----`;
  const found = findTokens(text);
  assert.deepEqual(found.map((t) => t.type), ['GitHub token', 'AWS access key ID', 'JWT', 'private key']);
  for (let i = 1; i < found.length; i++) assert.ok(found[i].start >= found[i - 1].end);
  assert.equal(findTokens(`ghp_${A(36, 'X')} `.repeat(500), 10).length, 10, 'the result limit is honoured');
});

test('agrees with the reference expressions on thousands of generated texts', () => {
  let seed = 7;
  const random = (n) => {
    seed = (seed * 1103515245 + 12345) & 0x7fffffff;
    return seed % n;
  };
  const pick = (list) => list[random(list.length)];
  const chars = (alphabet, n) => Array.from({ length: n }, () => alphabet[random(alphabet.length)]).join('');
  const ALNUM = 'abcXYZ019';
  const URLSAFE = 'abcXYZ019_-';
  const UPPERNUM = 'ABZ059';
  // Mostly the right length, sometimes just off it, sometimes much longer.
  const near = (n) => Math.max(0, n + pick([-1, 0, 0, 0, 0, 0, 0, 1, 2, 30]));
  const makers = [
    () => `gh${pick(['p', 'o', 'u', 's', 'r', 'x'])}_${chars(ALNUM, near(36))}`,
    () => `github_pat_${chars(`${ALNUM}_`, near(22))}`,
    () => `sk-ant-${pick(['', 'api03-', 'oat01-', 'oat-', 'ort9-'])}${chars(URLSAFE, near(24))}`,
    () => `sk-${pick(['', 'proj-', 'svcacct-', 'admin-'])}${chars(URLSAFE, near(32))}`,
    () => `${pick(['AKIA', 'ASIA', 'AKIB'])}${chars(UPPERNUM, near(16))}`,
    () => `xox${pick(['a', 'b', 'p', 'z'])}-${chars(`${ALNUM}-`, near(10))}`,
    () => `AIza${chars(`${ALNUM}_`, near(35))}`,
    () => `npm_${chars(ALNUM, near(36))}`,
    () => `glpat-${chars(URLSAFE, near(20))}`,
    () => `${pick(['sk', 'rk', 'pk'])}_live_${chars(ALNUM, near(24))}`,
    () => `hf_${chars(ALNUM, near(30))}`,
    () => `-----BEGIN ${pick(['', 'RSA ', 'EC ', 'OPENSSH ', 'rsa '])}${pick(['PRIVATE', 'PUBLIC'])} KEY-----`,
    () => `eyJ${chars(URLSAFE, near(10))}${pick(['.', '.', '.', ''])}eyJ${chars(URLSAFE, near(10))}${pick(['.', '.', ''])}${chars(URLSAFE, near(10))}`,
    () => chars('abc xyz.,', 1 + random(30)),
    () => chars(URLSAFE, 1 + random(50)),
  ];
  // Delimiters that are neither word characters nor part of any token alphabet.
  const delimiters = [' ', '\n', '"', "'", '=', ': ', ', ', '(', ')', '/', '?', '&', ';', '<', '>'];
  let withTokens = 0;
  let tokens = 0;
  const seenTypes = new Set();
  for (let round = 0; round < 6000; round++) {
    let text = '';
    for (let i = 1 + random(5); i > 0; i--) text += pick(makers)() + pick(delimiters);
    const expected = reference(text);
    assert.deepEqual(types(text), expected, JSON.stringify(text));
    if (expected.length) withTokens++;
    tokens += expected.length;
    for (const e of expected) seenTypes.add(e.slice(0, e.indexOf(':')));
  }
  // The comparison only means something if real tokens of every kind turn up often.
  assert.equal(seenTypes.size, REFERENCE.length, `every format was generated: ${[...seenTypes]}`);
  assert.ok(withTokens > 3000, `more than half of the texts held a token (${withTokens} of 6000, ${tokens} tokens)`);
});

test('time grows with the size of the input, not its shape', () => {
  // Inputs built so that a backtracking matcher starts over and over.
  // 2 MB of the first one took the old expressions about 20 minutes.
  const size = 2 * 1024 * 1024;
  const fill = (unit) => unit.repeat(Math.ceil(size / unit.length)).slice(0, size);
  const hostile = [
    'eyJ-', 'eyJaaaaaaaaaaaa-', `eyJ${A(12)}.eyJ-`, `eyJ${A(12)}.eyJ${A(12)}-`, 'sk-', 'sk-ant-', 'sk-ant-oat0', 'AKIA', 'github_pat_', `ghp_${A(300)} `,
    'xoxb-', `hf_${A(40)}_`, 'AIza', 'glpat-', 'sk_live_', '-----BEGIN ', 'npm_', 'e', 's', '-',
  ];
  for (const unit of hostile) {
    const text = fill(unit);
    const started = process.hrtime.bigint();
    findTokens(text);
    const ms = Number(process.hrtime.bigint() - started) / 1e6;
    // A few tens of milliseconds on a laptop. The limit is loose enough for a slow CI machine.
    assert.ok(ms < 2000, `${JSON.stringify(unit.slice(0, 20))} repeated to 2 MB took ${ms.toFixed(0)} ms`);
  }
});
