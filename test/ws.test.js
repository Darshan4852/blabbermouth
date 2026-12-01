'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { WsFrameReader, encodeFrame } = require('../src/ws');

function collect(options) {
  const messages = [];
  const reader = new WsFrameReader((m) => messages.push(m.toString()), options);
  return { reader, messages };
}

test('reads masked text frames', () => {
  const { reader, messages } = collect();
  reader.push(encodeFrame('hello'));
  reader.push(Buffer.concat([encodeFrame('one'), encodeFrame('two')]));
  assert.deepEqual(messages, ['hello', 'one', 'two']);
});

test('reassembles fragmented messages and ignores control frames in between', () => {
  const { reader, messages } = collect();
  reader.push(encodeFrame('first ', { fin: false }));
  reader.push(encodeFrame('ping-payload', { opcode: 9 }));
  reader.push(encodeFrame('second ', { opcode: 0, fin: false }));
  reader.push(encodeFrame('third', { opcode: 0 }));
  assert.deepEqual(messages, ['first second third']);
});

test('copes with frames split at every possible byte boundary', () => {
  const stream = Buffer.concat([encodeFrame('a'.repeat(5)), encodeFrame('b'.repeat(300)), encodeFrame('c'.repeat(70000)), encodeFrame('')]);
  for (const size of [1, 2, 3, 7, 13, 1000]) {
    const { reader, messages } = collect();
    for (let i = 0; i < stream.length; i += size) reader.push(stream.subarray(i, i + size));
    assert.deepEqual(messages.map((m) => `${m[0]}${m.length}`), ['a5', 'b300', 'c70000'], `chunk size ${size}`);
  }
});

test('skips compressed messages and stops collecting oversized ones', () => {
  const { reader, messages } = collect({ maxMessage: 10 });
  const compressed = encodeFrame('zzzz');
  compressed[0] |= 0x40; // RSV1: permessage-deflate
  reader.push(compressed);
  reader.push(encodeFrame('x'.repeat(50)));
  reader.push(encodeFrame('short'));
  assert.deepEqual(messages, ['short']);
});

test('stops when its byte budget is spent', () => {
  const { reader, messages } = collect({ budget: 8 });
  reader.push(encodeFrame('12345678'));
  reader.push(encodeFrame('never seen'));
  assert.deepEqual(messages, ['12345678']);
});
