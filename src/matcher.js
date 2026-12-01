'use strict';
// Multi-pattern search (Aho-Corasick) over ASCII-case-folded bytes.
//
// Every outgoing request is checked against a few hundred needles at once:
// each personal value in several encodings (plain, base64 at three
// alignments, md5/sha1/sha256 digests). A single pass over the bytes finds
// all of them, so the cost per request does not grow with the needle count.

const FOLD = new Uint8Array(256);
for (let i = 0; i < 256; i++) FOLD[i] = i >= 65 && i <= 90 ? i + 32 : i;

const isWordByte = (b) => (b >= 48 && b <= 57) || (b >= 65 && b <= 90) || (b >= 97 && b <= 122);

class Matcher {
  // patterns: [{ bytes: Buffer, caseSensitive?: boolean, boundary?: boolean, ... }]
  // Any extra properties are carried through untouched and returned with hits.
  constructor(patterns) {
    this.patterns = patterns.filter((p) => p.bytes && p.bytes.length > 0);
    this._build();
  }

  _build() {
    const patterns = this.patterns;

    // Map bytes to a small alphabet: bytes that occur in no pattern share
    // class 0, which keeps the transition table compact.
    const classOf = new Uint8Array(256);
    let classes = 1;
    for (const p of patterns) {
      for (const raw of p.bytes) {
        const b = FOLD[raw];
        if (classOf[b] === 0) classOf[b] = classes++;
      }
    }
    for (let i = 0; i < 256; i++) classOf[i] = classOf[FOLD[i]];
    this._classOf = classOf;
    this._classes = classes;

    let capacity = 1;
    for (const p of patterns) capacity += p.bytes.length;
    const next = new Int32Array(capacity * classes); // 0 means "no edge" while the trie is built
    const outputs = [null];
    let states = 1;

    patterns.forEach((p, index) => {
      let s = 0;
      for (const raw of p.bytes) {
        const c = classOf[raw];
        let t = next[s * classes + c];
        if (t === 0) {
          t = states++;
          outputs.push(null);
          next[s * classes + c] = t;
        }
        s = t;
      }
      (outputs[s] || (outputs[s] = [])).push(index);
    });

    // Breadth-first: compute failure links and complete the automaton so that
    // scanning needs exactly one table lookup per input byte.
    const fail = new Int32Array(states);
    const queue = new Int32Array(states);
    let head = 0;
    let tail = 0;
    for (let c = 0; c < classes; c++) {
      const t = next[c];
      if (t !== 0) queue[tail++] = t;
    }
    while (head < tail) {
      const s = queue[head++];
      const f = fail[s];
      if (outputs[f]) outputs[s] = outputs[s] ? outputs[s].concat(outputs[f]) : outputs[f];
      for (let c = 0; c < classes; c++) {
        const t = next[s * classes + c];
        if (t !== 0) {
          fail[t] = next[f * classes + c];
          queue[tail++] = t;
        } else {
          next[s * classes + c] = next[f * classes + c];
        }
      }
    }

    this._next = next;
    this._outputs = outputs;
    this._hasOutput = Uint8Array.from(outputs, (o) => (o ? 1 : 0));
  }

  // Scan a buffer. Returns a Map: pattern -> { count, index } (index of the
  // first verified occurrence).
  scan(buf, hits = new Map()) {
    if (this.patterns.length === 0 || buf.length === 0) return hits;
    const next = this._next;
    const classOf = this._classOf;
    const classes = this._classes;
    const hasOutput = this._hasOutput;
    let s = 0;
    for (let i = 0; i < buf.length; i++) {
      s = next[s * classes + classOf[buf[i]]];
      if (hasOutput[s] === 1) {
        for (const index of this._outputs[s]) {
          const p = this.patterns[index];
          const start = i - p.bytes.length + 1;
          if (p.caseSensitive && buf.compare(p.bytes, 0, p.bytes.length, start, i + 1) !== 0) continue;
          if (p.boundary) {
            if (start > 0 && isWordByte(buf[start - 1])) continue;
            if (i + 1 < buf.length && isWordByte(buf[i + 1])) continue;
          }
          const hit = hits.get(p);
          if (hit) hit.count++;
          else hits.set(p, { count: 1, index: start });
        }
      }
    }
    return hits;
  }

  scanString(str, hits) {
    return this.scan(Buffer.from(str, 'utf8'), hits);
  }
}

module.exports = { Matcher };
