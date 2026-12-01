'use strict';
// Minimal ASN.1 DER encoder: just enough to mint X.509 certificates.
// Node can parse certificates but cannot create them, and pulling in a
// crypto dependency for a tool that sits in the middle of your TLS traffic
// would defeat the point of being small enough to audit.

function encodeLength(n) {
  if (n < 0x80) return Buffer.from([n]);
  const bytes = [];
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n = Math.floor(n / 256);
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function tlv(tag, ...parts) {
  const body = Buffer.concat(parts.map((p) => (Buffer.isBuffer(p) ? p : Buffer.from(p))));
  return Buffer.concat([Buffer.from([tag]), encodeLength(body.length), body]);
}

const seq = (...parts) => tlv(0x30, ...parts);
const set = (...parts) => tlv(0x31, ...parts);
const octets = (buf) => tlv(0x04, buf);
const bool = (v) => tlv(0x01, Buffer.from([v ? 0xff : 0x00]));
const utf8 = (s) => tlv(0x0c, Buffer.from(s, 'utf8'));

// Unsigned big-endian bytes (or a small number) -> INTEGER.
function int(value) {
  let b = Buffer.isBuffer(value) ? value : Buffer.from([value]);
  let i = 0;
  while (i < b.length - 1 && b[i] === 0) i++;
  b = b.subarray(i);
  if (b[0] & 0x80) b = Buffer.concat([Buffer.from([0]), b]);
  return tlv(0x02, b);
}

function bits(buf, unused = 0) {
  return tlv(0x03, Buffer.from([unused]), buf);
}

function oid(dotted) {
  const parts = dotted.split('.').map(Number);
  const out = [parts[0] * 40 + parts[1]];
  for (const v of parts.slice(2)) {
    const stack = [v & 0x7f];
    let n = Math.floor(v / 128);
    while (n > 0) {
      stack.unshift((n & 0x7f) | 0x80);
      n = Math.floor(n / 128);
    }
    out.push(...stack);
  }
  return tlv(0x06, Buffer.from(out));
}

// UTCTime (YYMMDDHHMMSSZ); valid for dates before 2050, which is all we mint.
function utcTime(date) {
  const s = date.toISOString().replace(/[-:T]/g, '').slice(2, 14) + 'Z';
  return tlv(0x17, Buffer.from(s, 'ascii'));
}

// [n] EXPLICIT wrapper (constructed, context-specific).
const explicit = (n, ...parts) => tlv(0xa0 | n, ...parts);
// [n] IMPLICIT primitive (context-specific).
const implicit = (n, buf) => tlv(0x80 | n, buf);

function pem(label, der) {
  const b64 = der.toString('base64').replace(/(.{64})/g, '$1\n').trimEnd();
  return `-----BEGIN ${label}-----\n${b64}\n-----END ${label}-----\n`;
}

module.exports = { tlv, seq, set, octets, bool, utf8, int, bits, oid, utcTime, explicit, implicit, pem };
