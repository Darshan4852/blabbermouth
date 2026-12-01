'use strict';
// The same value can be written many ways in a request: "Jane Doe",
// "Jane+Doe", "%4aane%20Doe", "Jane Doe". The scanner undoes these before
// it looks; redaction and masking have to find them in the text as written.

const hex = (n, width) => n.toString(16).padStart(width, '0');
const quote = (s) => s.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');

// The plain forms of a tripwire: MAC addresses and UUIDs are also written
// with other separators, or none.
function plainForms(wire) {
  const value = wire.value;
  const forms = new Set([value]);
  if (wire.kind === 'device') {
    const bare = value.replace(/[:-]/g, '');
    if (wire.mac && /^[0-9a-f]{12}$/i.test(bare)) {
      for (const sep of [':', '-', '']) forms.add(bare.match(/.{2}/g).join(sep));
    } else if (/^[0-9a-f]{32}$/i.test(bare)) {
      forms.add(bare);
      forms.add(bare.replace(/^(.{8})(.{4})(.{4})(.{4})/, '$1-$2-$3-$4-'));
    }
  } else if (wire.kind === 'homedir' && value.includes('\\')) {
    forms.add(value.replace(/\\/g, '\\\\'));
  }
  return [...forms];
}

// Every way to write one character. Alternatives hardly ever share a first
// character, and nothing repeats without a bound, so matching stays linear.
function charSource(ch, { plus, ignoreCase }) {
  const out = new Set();
  const cases = ignoreCase && /^[a-z]$/i.test(ch) ? [ch.toLowerCase(), ch.toUpperCase()] : [ch];
  for (const c of cases) {
    out.add(quote(c));
    // As UTF-8 bytes, each one raw (a char per byte) or percent-encoded.
    const bytes = [...Buffer.from(c, 'utf8')];
    out.add(bytes.map((b) => {
      const pct = `%${hexAnyCase(hex(b, 2))}`;
      return bytes.length === 1 ? pct : `(?:\\x${hex(b, 2)}|${pct})`;
    }).join(''));
    // As JSON escapes.
    out.add([...Array(c.length).keys()].map((i) => `\\\\u${hexAnyCase(hex(c.charCodeAt(i), 4))}`).join(''));
  }
  if (ch === '/' || ch === '"') out.add(`\\\\${quote(ch)}`);
  if (ch === ' ' && plus) out.add('\\+');
  return `(?:${[...out].join('|')})`;
}

const hexAnyCase = (digits) => digits.replace(/[a-f]/g, (d) => `[${d}${d.toUpperCase()}]`);

// A pattern that finds a value however it is spelled. With `plus`, a space may
// also be a "+", as in query strings and form bodies.
function spellingPattern(value, { plus = false, ignoreCase = true } = {}) {
  let source = '';
  // A run of backslashes is taken whole: each doubled (JSON), or as it is.
  for (const part of value.match(/\\+|[^\\]/gsu) || []) {
    if (part[0] === '\\') {
      const n = part.length;
      source += `(?:\\\\{${2 * n}}|\\\\{${n}}|(?:%5[cC]){${n}}|(?:\\\\u005[cC]){${n}})`;
    } else source += charSource(part, { plus, ignoreCase });
  }
  return new RegExp(source, 'g');
}

// Undo percent-encoding and "+" in text that holds one char per byte.
function decodePercent(text, plus = true) {
  return (plus ? text.replace(/\+/g, ' ') : text).replace(/%([0-9a-fA-F]{2})/g, (_, digits) => String.fromCharCode(parseInt(digits, 16)));
}

// A "+" outside a query string is just a "+". Where both readings are
// possible, both are looked at.
function decodings(text) {
  const out = [decodePercent(text)];
  if (text.includes('+') && text.includes('%')) out.push(decodePercent(text, false));
  return out;
}

module.exports = { plainForms, spellingPattern, decodePercent, decodings };
