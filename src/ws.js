'use strict';
// Reads the client-to-server half of a WebSocket connection and hands each
// complete message to a callback, so that messages can be scanned like
// request bodies. It only observes: bytes are forwarded elsewhere, untouched.

class WsFrameReader {
  constructor(onMessage, { maxMessage = 1024 * 1024, budget = 64 * 1024 * 1024 } = {}) {
    this.onMessage = onMessage;
    this.maxMessage = maxMessage;
    this.budget = budget; // total bytes we are willing to collect on one connection
    this.head = null; // bytes of a frame header split across chunks
    this.remaining = 0; // payload bytes still to come for the current frame
    this.mask = null;
    this.maskPos = 0;
    this.fin = true;
    this.control = false;
    this.collecting = false;
    this.parts = [];
    this.size = 0;
  }

  push(chunk) {
    let data = this.head ? Buffer.concat([this.head, chunk]) : chunk;
    this.head = null;
    let offset = 0;

    while (offset < data.length) {
      if (this.remaining > 0) {
        const n = Math.min(this.remaining, data.length - offset);
        if (this.collecting && !this.control) {
          const part = Buffer.from(data.subarray(offset, offset + n));
          if (this.mask) for (let i = 0; i < n; i++) part[i] ^= this.mask[(this.maskPos + i) & 3];
          this.parts.push(part);
          this.size += n;
        }
        this.maskPos = (this.maskPos + n) & 3;
        this.remaining -= n;
        offset += n;
        if (this.remaining === 0) this._frameDone();
        continue;
      }

      const available = data.length - offset;
      if (available < 2) break;
      const b0 = data[offset];
      const b1 = data[offset + 1];
      const masked = (b1 & 0x80) !== 0;
      const len7 = b1 & 0x7f;
      const headerSize = 2 + (len7 === 126 ? 2 : len7 === 127 ? 8 : 0) + (masked ? 4 : 0);
      if (available < headerSize) break;

      let length = len7;
      let at = offset + 2;
      if (len7 === 126) {
        length = data.readUInt16BE(at);
        at += 2;
      } else if (len7 === 127) {
        length = Number(data.readBigUInt64BE(at));
        at += 8;
      }
      this.mask = masked ? Buffer.from(data.subarray(at, at + 4)) : null;
      this.maskPos = 0;
      offset += headerSize;

      const opcode = b0 & 0x0f;
      this.fin = (b0 & 0x80) !== 0;
      this.control = opcode >= 8;
      if (opcode === 1 || opcode === 2) {
        // A new message. Compressed messages (RSV1) are not readable.
        const compressed = (b0 & 0x40) !== 0;
        this.parts = [];
        this.size = 0;
        this.collecting = !compressed && this.budget > 0;
      }
      if (this.collecting && this.size + length > this.maxMessage) this.collecting = false;
      this.remaining = length;
      if (length === 0) this._frameDone();
    }

    if (offset < data.length) this.head = Buffer.from(data.subarray(offset));
  }

  _frameDone() {
    if (this.control || !this.fin) return;
    if (this.parts.length) {
      const message = this.parts.length === 1 ? this.parts[0] : Buffer.concat(this.parts, this.size);
      this.budget -= message.length;
      this.parts = [];
      this.size = 0;
      this.onMessage(message);
    }
  }
}

// Build one client-to-server frame (masked, as the protocol requires). Used
// by the tests to speak WebSocket without a dependency.
function encodeFrame(payload, { opcode = 1, fin = true, mask = Buffer.from([1, 2, 3, 4]) } = {}) {
  const body = Buffer.from(payload);
  const header = [(fin ? 0x80 : 0) | opcode];
  if (body.length < 126) header.push(0x80 | body.length);
  else if (body.length < 65536) header.push(0x80 | 126, body.length >> 8, body.length & 0xff);
  else {
    const len = Buffer.alloc(8);
    len.writeBigUInt64BE(BigInt(body.length));
    header.push(0x80 | 127, ...len);
  }
  const masked = Buffer.from(body);
  for (let i = 0; i < masked.length; i++) masked[i] ^= mask[i & 3];
  return Buffer.concat([Buffer.from(header), mask, masked]);
}

module.exports = { WsFrameReader, encodeFrame };
