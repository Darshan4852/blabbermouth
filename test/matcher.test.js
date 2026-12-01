'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { Matcher } = require('../src/matcher');

const P = (text, extra = {}) => ({ bytes: Buffer.from(text), text, ...extra });
const found = (matcher, haystack) =>
  Object.fromEntries([...matcher.scan(Buffer.from(haystack))].map(([p, hit]) => [p.text, hit.count]));

test('finds every pattern in one pass, including overlapping ones', () => {
  const m = new Matcher([P('he'), P('she'), P('his'), P('hers')]);
  assert.deepEqual(found(m, 'ushers and his sheep'), { she: 2, he: 2, hers: 1, his: 1 });
});

test('matching is ASCII case-insensitive unless a pattern asks otherwise', () => {
  const m = new Matcher([P('Jane.Doe@Example.com'), P('QUJD', { caseSensitive: true })]);
  assert.deepEqual(found(m, 'JANE.DOE@EXAMPLE.COM qujd QUJD'), { 'Jane.Doe@Example.com': 1, QUJD: 1 });
});

test('boundary patterns only match whole words', () => {
  const m = new Matcher([P('alex', { boundary: true })]);
  assert.deepEqual(found(m, 'alexandria'), {});
  assert.deepEqual(found(m, '/Users/alex/code and "alex", alex'), { alex: 3 });
});

test('reports the index of the first occurrence', () => {
  const pattern = P('needle');
  const hit = new Matcher([pattern]).scan(Buffer.from('hay needle hay needle')).get(pattern);
  assert.deepEqual(hit, { count: 2, index: 4 });
});

test('handles binary data and an empty pattern list', () => {
  const m = new Matcher([{ bytes: Buffer.from([0x00, 0xff, 0x10]), text: 'bin' }]);
  assert.deepEqual(found(m, Buffer.from([1, 0, 0xff, 0x10, 2, 0, 0xff, 0x10])), { bin: 2 });
  assert.equal(new Matcher([]).scan(Buffer.from('anything')).size, 0);
});

test('agrees with a naive search on random input', () => {
  // Small alphabet and short patterns make overlaps and shared prefixes common.
  let seed = 42;
  const random = (n) => {
    seed = (seed * 1103515245 + 12345) & 0x7fffffff;
    return seed % n;
  };
  const word = (min, max) => Array.from({ length: min + random(max - min + 1) }, () => 'abcAB'[random(5)]).join('');
  for (let round = 0; round < 200; round++) {
    const texts = [...new Set(Array.from({ length: 1 + random(8) }, () => word(1, 5)))];
    const patterns = texts.map((t) => P(t, { caseSensitive: random(2) === 0 }));
    const haystack = word(0, 120);
    const expected = {};
    for (const p of patterns) {
      let count = 0;
      const hay = p.caseSensitive ? haystack : haystack.toLowerCase();
      const needle = p.caseSensitive ? p.text : p.text.toLowerCase();
      for (let i = hay.indexOf(needle); i !== -1; i = hay.indexOf(needle, i + 1)) count++;
      if (count) expected[p.text] = (expected[p.text] || 0) + count;
    }
    // Two patterns can share text only if they differ in case-sensitivity; texts are unique here.
    assert.deepEqual(found(new Matcher(patterns), haystack), expected, `patterns=${JSON.stringify(texts)} haystack=${haystack}`);
  }
});
