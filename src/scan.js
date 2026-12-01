'use strict';
// Scans one outgoing request (URL, headers, body) for tripwires and for
// things that look like credentials, and says where each one was found.

const crypto = require('node:crypto');
const zlib = require('node:zlib');
const { Matcher } = require('./matcher');
const { buildPatterns } = require('./tripwires');
const { findTokens } = require('./tokens');
const { Homes } = require('./homes');
const { plainForms, spellingPattern, decodePercent, decodings } = require('./spelling');

const MAX_INFLATED = 16 * 1024 * 1024;
const MAX_JSON_BYTES = 8 * 1024 * 1024;
const MAX_WALK_NODES = 50000;
const MAX_PATTERN_TEXT = 2 * 1024 * 1024;
const MAX_SECRETS = 400;
const MAX_DETECTED_PER_TYPE = 25; // distinct credentials of one format tracked individually
const MAX_KEPT_TEXT = 2048; // longest path or command line kept in a record
const MAX_MASK_INPUT = 16 * 1024;

// A substring keeps the whole string it was cut from alive. Anything we keep
// that was cut out of a request (a field name, a path) is copied first, so a
// megabyte of body is not held in memory by a twelve-character label.
const detach = (text) => (text.length < 12 ? text : Buffer.from(text, 'utf8').toString('utf8'));

const SECRET_PARAM = /token|secret|password|passwd|signature|credential|api[-_]?key|apikey|auth/i;
const AUTH_HEADER = /(^|-)(authorization|auth|token|api-?key|apikey|key|secret|cookie|session|credentials?|password|signature|csrf|xsrf)(-|$)/i;
const CREDENTIAL_KEY = /(^|[_.\-\[])(password|passwd|pwd|secret|token|api_?key|apikey|key|credentials?|refresh_token|access_token|id_token|client_secret|assertion|code|auth|authorization|jwt|bearer|session|cookie)\]?$/i;
// The part of a request to an LLM API that the model reads.
const PROMPT_PATH = /^\$(\.request)?\.(messages|input|contents?|system|systemInstruction|system_instruction|prompt|instructions)(?![\w$])/;
const ID_KEY = /^(.*[_.\-])?(anonymous_?id|anon_?id|distinct_?id|device_?id|machine_?id|install(ation)?_?id|client_?id|user_?id|session_?id|visitor_?id|hardware_?id|host_?id|uuid|guid|fingerprint|mac_?address|hostname|host_?name|user_?name|username|email|ip_?address|os_?user|project_?id|org(anization)?_?id|account_?id|tenant_?id)$/i;

function tryCall(fn, ...args) {
  try {
    return fn(...args);
  } catch {
    return null;
  }
}

// Undo Content-Encoding (or a sniffed compression format) so the body can be
// searched. Truncated input is tolerated: we only ever read, never forward.
function decodeBody(buf, contentEncoding = '') {
  if (!buf || buf.length === 0) return { data: buf || Buffer.alloc(0), encoding: '' };
  const declared = String(contentEncoding).toLowerCase().split(',').map((s) => s.trim()).filter(Boolean).pop() || '';
  const zopts = { finishFlush: zlib.constants.Z_SYNC_FLUSH, maxOutputLength: MAX_INFLATED };

  if (declared === 'gzip' || declared === 'x-gzip' || (buf[0] === 0x1f && buf[1] === 0x8b)) {
    const out = tryCall(zlib.gunzipSync, buf, zopts);
    if (out) return { data: out, encoding: 'gzip' };
  }
  if (declared === 'deflate' || (buf[0] === 0x78 && [0x01, 0x5e, 0x9c, 0xda].includes(buf[1]))) {
    const out = tryCall(zlib.inflateSync, buf, zopts) || (declared === 'deflate' ? tryCall(zlib.inflateRawSync, buf, zopts) : null);
    if (out) return { data: out, encoding: 'deflate' };
  }
  if (declared === 'br') {
    const out = tryCall(zlib.brotliDecompressSync, buf, {
      finishFlush: zlib.constants.BROTLI_OPERATION_FLUSH,
      maxOutputLength: MAX_INFLATED,
    });
    if (out) return { data: out, encoding: 'br' };
  }
  if ((declared === 'zstd' || (buf[0] === 0x28 && buf[1] === 0xb5 && buf[2] === 0x2f && buf[3] === 0xfd)) && zlib.zstdDecompressSync) {
    const out = tryCall(zlib.zstdDecompressSync, buf, { maxOutputLength: MAX_INFLATED });
    if (out) return { data: out, encoding: 'zstd' };
  }
  const undecoded = declared && declared !== 'identity';
  return { data: buf, encoding: '', undecoded: undecoded ? declared : undefined };
}

function encodeBody(data, encoding) {
  switch (encoding) {
    case 'gzip':
      return zlib.gzipSync(data);
    case 'deflate':
      return zlib.deflateSync(data);
    case 'br':
      return zlib.brotliCompressSync(data);
    case 'zstd':
      return zlib.zstdCompressSync(data);
    default:
      return data;
  }
}

// gRPC bodies are a sequence of length-prefixed messages, each optionally
// compressed on its own.
function decodeGrpc(buf, grpcEncoding) {
  const parts = [];
  let offset = 0;
  while (offset + 5 <= buf.length) {
    const compressed = buf[offset] === 1;
    const length = buf.readUInt32BE(offset + 1);
    const end = Math.min(buf.length, offset + 5 + length);
    let message = buf.subarray(offset + 5, end);
    if (compressed) message = decodeBody(message, grpcEncoding || 'gzip').data;
    parts.push(message);
    offset = end;
  }
  return parts.length ? Buffer.concat(parts) : buf;
}

function safeDecodeURIComponent(s) {
  try {
    return decodeURIComponent(s.replace(/\+/g, ' '));
  } catch {
    // Decode what we can, byte by byte.
    return s.replace(/%([0-9a-fA-F]{2})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)));
  }
}

// A tag such as ‹watched value "x"› can itself contain the value.
function replaceOutsideTags(text, pattern, tag) {
  return text.replace(new RegExp(`‹[^‹›]{0,200}›|${pattern.source}`, pattern.flags), (found) => (found[0] === '‹' && found.endsWith('›') ? found : tag));
}

function oddBackslashesBefore(text, index) {
  let start = index;
  while (start > 0 && text[start - 1] === '\\') start--;
  return (index - start) % 2 === 1;
}

// "$.messages[12].content[0].text" -> "$.messages[].content[].text", so that
// the same field in many array items reads as one place, not hundreds.
function formatPath(path) {
  const general = path.replace(/\[\d+\]/g, '[]');
  return general.length > 60 ? general.slice(0, 28) + '…' + general.slice(-28) : general;
}

class Scanner {
  // homes: { configured, trust }, see homes.js
  constructor(wires = [], { homes } = {}) {
    // The matcher's table grows with the number of patterns. A few hundred
    // secrets is far more than a real environment holds; beyond that the
    // extra ones are left out rather than costing tens of megabytes.
    const secrets = wires.filter((w) => w.kind === 'secret');
    this.ignoredSecrets = Math.max(0, secrets.length - MAX_SECRETS);
    if (this.ignoredSecrets) {
      const keep = new Set(secrets.slice(0, MAX_SECRETS));
      wires = wires.filter((w) => w.kind !== 'secret' || keep.has(w));
    }
    this.wires = wires;
    this.matcher = new Matcher(buildPatterns(wires));
    this._knownSecrets = new Set(wires.filter((w) => w.kind === 'secret').map((w) => w.value));
    this._detected = new Map(); // fingerprint -> pseudo-wire for pattern-detected tokens
    this._detectedCount = new Map(); // type -> how many distinct ones so far
    this._redactors = null;
    this.homes = new Homes(homes);
    this._homesOf = new Map(); // wire id -> where that secret belongs (null: not known)
    for (const wire of wires) if (wire.kind === 'secret') this._homesOf.set(wire.id, this.homes.ofWire(wire));
  }

  _wireValue(id) {
    if (!this._values) this._values = new Map(this.wires.map((w) => [w.id, w.value]));
    return this._values.get(id);
  }

  // --- pattern-detected credentials ---------------------------------------

  _detectedWire(type, value) {
    const fingerprint = crypto.createHash('sha256').update(value).digest('hex').slice(0, 12);
    let wire = this._detected.get(fingerprint);
    if (wire) return wire;
    // Some services use a new token on every request. Past a point they are
    // counted together rather than one entry each.
    const homes = this.homes.ofToken(type, value);
    const seen = (this._detectedCount.get(type) || 0) + 1;
    this._detectedCount.set(type, seen);
    if (seen > MAX_DETECTED_PER_TYPE) {
      const key = `others:${type}:${homes ? homes[0] : ''}`;
      wire = this._detected.get(key);
      if (!wire) {
        wire = { id: `dx${this._detected.size + 1}`, kind: 'secret', detected: true, label: `${type} (several others)`, labels: [], severity: 'high', name: type };
        this._detected.set(key, wire);
        this._homesOf.set(wire.id, homes);
      }
      return wire;
    }
    const prefix = /^[A-Za-z_-]{2,12}[_-]/.exec(value.slice(0, 16));
    wire = {
      id: `d${this._detected.size + 1}`,
      kind: 'secret',
      detected: true,
      label: `${type}${prefix ? ` ${detach(prefix[0])}…` : ''} #${fingerprint.slice(0, 6)}`,
      labels: [],
      severity: 'high',
      name: type,
    };
    this._detected.set(fingerprint, wire);
    this._homesOf.set(wire.id, homes);
    return wire;
  }

  _scanTokens(text, add) {
    if (!text || text.length < 16) return;
    for (const token of findTokens(text)) {
      const value = text.slice(token.start, token.end);
      if (this._knownSecrets.has(value)) continue;
      add(this._detectedWire(token.type, value), 'plain', token.start);
    }
  }

  // --- the scan -----------------------------------------------------------

  // request: { host, category, url, headers: [[name, value], ...], body, contentEncoding, contentType, grpcEncoding }
  scanRequest(request) {
    const findings = new Map();
    const ids = new Set();
    const category = request.category || 'other';

    const record = (wire, encoding, where, detail, count = 1) => {
      if (wire.kind === 'project' && (category === 'code' || category === 'llm')) return; // cloning your own repo is not a leak
      if (wire.kind === 'username' && category === 'code' && where === 'url') return; // nor is your account name in its own URL
      const key = `${wire.id}|${encoding}|${where}|${detail}`;
      const existing = findings.get(key);
      if (existing) {
        existing.count += count;
        return;
      }
      const fate = wire.kind === 'secret' ? this.homes.judge(this._homesOf.get(wire.id), request.host, category) : null;
      const cls = this._classify(wire, where, detail, category, fate);
      const extra = {};
      if (cls === 'credential') extra.verified = fate === 'home';
      // A secret that went to the wrong place: say where it belongs.
      if (fate === 'away') extra.belongs = this._homesOf.get(wire.id)[0];
      findings.set(key, {
        wire: wire.id,
        kind: wire.kind,
        label: wire.label,
        name: wire.name,
        detected: !!wire.detected,
        encoding,
        where,
        detail: detach(detail),
        count,
        severity: wire.severity,
        class: cls,
        ...extra,
      });
    };

    // URL and header text arrives as one char per byte (latin1), so it is
    // converted back the same way to compare the bytes that were really sent.
    const scanText = (text, where, detail) => {
      if (!text) return;
      const hits = this.matcher.scan(Buffer.from(text, 'latin1'));
      if (text.includes('%') || text.includes('+')) {
        // The same occurrence can show up in both the raw and the decoded
        // text; count it once.
        for (const decoded of decodings(text)) {
          for (const [pattern, hit] of this.matcher.scan(Buffer.from(decoded, 'latin1'))) {
            const raw = hits.get(pattern);
            if (!raw || hit.count > raw.count) hits.set(pattern, hit);
          }
        }
      }
      for (const [pattern, hit] of hits) record(pattern.wire, pattern.encoding, where, detail, hit.count);
      this._scanTokens(text, (wire, encoding) => record(wire, encoding, where, detail));
    };

    // URL: path, then each query parameter.
    const url = String(request.url || '');
    const queryAt = url.indexOf('?');
    scanText(queryAt === -1 ? url : url.slice(0, queryAt), 'url', 'path');
    if (queryAt !== -1) {
      for (const pair of url.slice(queryAt + 1).split('&')) {
        const eq = pair.indexOf('=');
        const name = safeDecodeURIComponent(eq === -1 ? pair : pair.slice(0, eq));
        scanText(eq === -1 ? '' : pair.slice(eq + 1), 'url', `?${name}`);
        if (name.length <= 64 && ID_KEY.test(name)) ids.add(detach(name));
      }
    }

    // Headers.
    for (const [name, value] of request.headers || []) {
      if (!name || name[0] === ':') continue;
      scanText(String(value), 'header', name.toLowerCase());
    }

    // Body.
    let bodyNote;
    if (request.body && request.body.length) {
      bodyNote = this._scanBody(request, category, record, ids);
    }

    // A home directory path (and often a repo name) contains the username;
    // reporting both for the same spot says one thing twice.
    for (const [key, finding] of findings) {
      if (finding.kind !== 'username' || finding.encoding !== 'plain') continue;
      const username = (this._wireValue(finding.wire) || '').toLowerCase();
      let covered = 0;
      for (const other of findings.values()) {
        if ((other.kind !== 'homedir' && other.kind !== 'project') || other.encoding !== 'plain') continue;
        if (other.where !== finding.where || other.detail !== finding.detail) continue;
        if ((this._wireValue(other.wire) || '').toLowerCase().includes(username)) covered += other.count;
      }
      if (covered >= finding.count) findings.delete(key);
      else finding.count -= covered;
    }

    return { findings: [...findings.values()], ids: [...ids].sort(), bodyNote };
  }

  _scanBody(request, category, record, ids) {
    const contentType = String(request.contentType || '').toLowerCase();
    let { data, undecoded } = decodeBody(request.body, request.contentEncoding);
    if (contentType.startsWith('application/grpc') || contentType.startsWith('application/connect+')) {
      data = decodeGrpc(data, request.grpcEncoding);
    }

    const rawHits = this.matcher.scan(data);
    const text = data.length <= MAX_PATTERN_TEXT ? data.toString('latin1') : data.subarray(0, MAX_PATTERN_TEXT).toString('latin1');
    const tokenHits = [];
    this._scanTokens(text, (wire, encoding, index) => tokenHits.push({ wire, encoding, index }));

    const looksJson = contentType.includes('json') || data[0] === 0x7b || data[0] === 0x5b;
    const hasEscapes = looksJson && (text.includes('\\u') || text.includes('\\/'));
    const wantIds = category !== 'llm' && looksJson;
    const attributed = new Set();

    if (looksJson && data.length <= MAX_JSON_BYTES && (rawHits.size || tokenHits.length || hasEscapes || wantIds)) {
      const parsed = this._parseJson(data);
      if (parsed !== undefined) {
        this._walk(parsed, (path, key, value) => {
          if (wantIds && key && key.length <= 64 && ID_KEY.test(key) && (typeof value === 'number' || (typeof value === 'string' && value.length >= 3))) ids.add(detach(key));
          if (typeof value !== 'string' || value.length < 4) return;
          if (!rawHits.size && !tokenHits.length && !hasEscapes) return;
          const hits = this.matcher.scanString(value);
          for (const [pattern, hit] of hits) {
            attributed.add(`${pattern.wire.id}|${pattern.encoding}`);
            record(pattern.wire, pattern.encoding, 'body', formatPath(path), hit.count);
          }
          if (tokenHits.length) {
            this._scanTokens(value, (wire, encoding) => {
              attributed.add(`${wire.id}|${encoding}`);
              record(wire, encoding, 'body', formatPath(path));
            });
          }
        });
      }
    } else if (contentType.includes('x-www-form-urlencoded') && data.length <= MAX_PATTERN_TEXT) {
      for (const pair of text.split('&')) {
        const eq = pair.indexOf('=');
        if (eq === -1) continue;
        const name = safeDecodeURIComponent(pair.slice(0, eq));
        const value = decodePercent(pair.slice(eq + 1));
        if (name.length <= 64 && ID_KEY.test(name) && value.length >= 3) ids.add(detach(name));
        const hits = this.matcher.scan(Buffer.from(value, 'latin1'));
        for (const [pattern, hit] of hits) {
          attributed.add(`${pattern.wire.id}|${pattern.encoding}`);
          record(pattern.wire, pattern.encoding, 'body', name, hit.count);
        }
        this._scanTokens(value, (wire, encoding) => {
          attributed.add(`${wire.id}|${encoding}`);
          record(wire, encoding, 'body', name);
        });
      }
    }

    // Anything found in the raw bytes that we could not pin to a field.
    for (const [pattern, hit] of rawHits) {
      if (!attributed.has(`${pattern.wire.id}|${pattern.encoding}`)) record(pattern.wire, pattern.encoding, 'body', '', hit.count);
    }
    for (const { wire, encoding } of tokenHits) {
      if (!attributed.has(`${wire.id}|${encoding}`)) record(wire, encoding, 'body', '');
    }

    if (undecoded) return `body is ${undecoded}-encoded and could not be decoded`;
    if (request.bodyTruncated) return 'body was larger than the scan limit; only the first part was scanned';
    return undefined;
  }

  _parseJson(data) {
    const text = data.toString('utf8');
    const direct = tryCall(JSON.parse, text);
    if (direct !== null) return direct;
    // Newline-delimited JSON (analytics batches, Sentry envelopes).
    const lines = text.split('\n').filter((l) => l.trim());
    if (lines.length > 1 && lines.length <= 5000) {
      const parsed = lines.map((l) => tryCall(JSON.parse, l)).filter((v) => v !== null);
      if (parsed.length) return parsed;
    }
    return undefined;
  }

  _walk(root, visit) {
    let nodes = 0;
    const stack = [[root, '$', '']];
    while (stack.length && nodes < MAX_WALK_NODES) {
      const [value, path, key] = stack.pop();
      nodes++;
      if (value === null || typeof value !== 'object') {
        visit(path, key, value);
        continue;
      }
      // Children beyond the budget are never visited, so they are not queued either.
      const room = MAX_WALK_NODES - nodes - stack.length;
      if (room <= 0) continue;
      if (Array.isArray(value)) {
        for (let i = Math.min(value.length, room) - 1; i >= 0; i--) stack.push([value[i], `${path}[${i}]`, key]);
      } else {
        const keys = Object.keys(value);
        for (let i = Math.min(keys.length, room) - 1; i >= 0; i--) {
          const k = keys[i];
          stack.push([value[k], k.length <= 64 && /^[A-Za-z_$][\w$]*$/.test(k) ? `${path}.${k}` : `${path}[${JSON.stringify(k.length <= 64 ? k : `${k.slice(0, 61)}...`)}]`, k]);
        }
      }
    }
  }

  // leak        personal data or a secret going somewhere it has no business going
  // credential  a secret used the way credentials are used (auth header, token field),
  //             on a server it belongs to or one that cannot be checked
  // prompt      personal data inside a request to an LLM API (i.e. in the model's context)
  _classify(wire, where, detail, category, fate) {
    if (wire.kind === 'secret') {
      // What the field is called says nothing about who is reading it.
      if (fate === 'away') return 'leak';
      if (category === 'llm' && where === 'body' && PROMPT_PATH.test(detail)) return 'leak';
      if (where === 'header' && AUTH_HEADER.test(detail)) return 'credential';
      if (where === 'url' && detail.startsWith('?') && CREDENTIAL_KEY.test(detail.slice(1))) return 'credential';
      if (where === 'body' && detail && CREDENTIAL_KEY.test(detail.replace(/\[\d+\]$/, ''))) return 'credential';
      if (wire.detected && wire.name === 'JWT' && where !== 'body') return 'credential';
      return 'leak';
    }
    if (category === 'llm' && (where === 'body' || where === 'ws')) return 'prompt';
    return 'leak';
  }

  // --- masking ------------------------------------------------------------

  // Text we keep (request paths in the report and the saved run) must not
  // become a copy of what we were watching for. Secrets are replaced
  // outright; personal values are replaced by the name of their tripwire.
  mask(text) {
    if (!text) return text;
    // Only the start of a very long path is kept, so only that much is worked on.
    let out = String(text);
    const clipped = out.length > MAX_MASK_INPUT;
    if (clipped) out = out.slice(0, MAX_MASK_INPUT);

    // Credentials recognised by their format.
    const tokens = findTokens(out);
    if (tokens.length) {
      let rebuilt = '';
      let last = 0;
      for (const token of tokens) {
        rebuilt += out.slice(last, token.start) + '‹secret›';
        last = token.end;
      }
      out = rebuilt + out.slice(last);
    }

    for (const wire of this.wires) {
      const value = wire.value;
      if (!value || value.length < 4) continue;
      if (wire.kind === 'secret') {
        if (out.includes(value)) out = out.split(value).join('‹secret›');
      } else if (wire.kind !== 'project') {
        const tag = `‹${wire.label}›`;
        for (const form of new Set([value, encodeURIComponent(value)])) {
          if (out.toLowerCase().includes(form.toLowerCase())) out = replaceOutsideTags(out, new RegExp(form.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'gi'), tag);
        }
      }
    }

    // The rest of what the scanner can read: "+" for a space, and characters
    // percent-encoded one by one. Only values that are there are looked for.
    if (/[%+]/.test(out)) {
      const present = new Set();
      for (const decoded of decodings(out)) {
        for (const [pattern] of this.matcher.scan(Buffer.from(decoded, 'latin1'))) if (pattern.encoding === 'plain') present.add(pattern.wire);
      }
      for (const wire of present) {
        if (wire.kind === 'project' || wire.value.length < 4) continue;
        const secret = wire.kind === 'secret';
        for (const form of plainForms(wire)) out = replaceOutsideTags(out, spellingPattern(form, { plus: true, ignoreCase: !secret }), secret ? '‹secret›' : `‹${wire.label}›`);
      }
    }

    // Query parameters that are credentials by name. The name is matched
    // with a bounded length, so this cannot be made to backtrack.
    out = out.replace(/([?&])([^=&#\s"']{1,128})=([^&#\s"']*)/g, (all, sep, name) => (SECRET_PARAM.test(name) ? `${sep}${name}=‹secret›` : all));

    if (out.length > MAX_KEPT_TEXT || clipped) out = `${out.slice(0, MAX_KEPT_TEXT)}…`;
    return detach(out);
  }

  // A command line, made safe to print and store: arguments that are
  // credentials by position or by shape are replaced before the usual masking.
  maskCommand(argv) {
    const secretFlag = /^--?[\w-]{0,40}(token|password|passwd|secret|api[-_]?key|apikey|auth|credential|bearer)[\w-]{0,40}$/i;
    const out = [];
    // A command line can be megabytes long. What is shown is its beginning.
    argv = argv.slice(0, 64).map((arg) => String(arg).slice(0, 4096));
    for (let i = 0; i < argv.length; i++) {
      let arg = String(argv[i]);
      const previous = i > 0 ? String(argv[i - 1]) : '';
      const assignment = /^(--?[\w-]{1,80})=/.exec(arg);
      if (secretFlag.test(previous) && !arg.startsWith('-')) arg = '‹secret›';
      else if (assignment && secretFlag.test(assignment[1])) arg = `${assignment[1]}=‹secret›`;
      else if (/^(authorization|proxy-authorization|cookie|x-api-key|api-key|x-auth-token)\s*:/i.test(arg)) arg = `${arg.slice(0, arg.indexOf(':') + 1)} ‹secret›`;
      else if ((previous === '-u' || previous === '--user') && arg.includes(':')) arg = `${arg.slice(0, arg.indexOf(':') + 1)}‹secret›`;
      out.push(/[\s"']/.test(arg) ? JSON.stringify(arg) : arg);
    }
    return this.mask(out.join(' ').replace(/\b(bearer|token)\s+[A-Za-z0-9._~+/=-]{12,}/gi, '$1 ‹secret›'));
  }

  // --- redaction ----------------------------------------------------------

  _buildRedactors() {
    const REPLACEMENT = {
      email: 'redacted@example.invalid',
      name: 'Redacted Name',
      hostname: 'redacted-host',
      device: 'REDACTED-DEVICE-ID',
      custom: 'REDACTED',
    };
    this._redactors = [];
    for (const wire of this.wires) {
      const replacement = REPLACEMENT[wire.kind];
      if (!replacement) continue;
      for (const value of plainForms(wire)) {
        this._redactors.push({
          wire,
          length: value.length,
          replacement,
          text: spellingPattern(value),
          form: value.includes(' ') ? spellingPattern(value, { plus: true }) : null,
        });
      }
    }
    this._redactors.sort((a, b) => b.length - a.length);
  }

  // Replace personal values in a latin1 string, however they are spelled.
  // `form` says that "+" may stand for a space. Returns [newText, wiresRedacted].
  redactText(text, form = false) {
    if (!this._redactors) this._buildRedactors();
    const wires = new Set();
    let out = text;
    for (const r of this._redactors) {
      if (out.length < r.length) continue;
      out = out.replace((form && r.form) || r.text, (found, offset, whole) => {
        // "\\\\u0041" in JSON is a backslash and "u0041", not an escape.
        if (found[0] === '\\' && oddBackslashesBefore(whole, offset)) return found;
        wires.add(r.wire.id);
        // Written the way the value was, so that it stays valid where it is.
        if (/%[0-9a-f]{2}/i.test(found)) return encodeURIComponent(r.replacement);
        return form && found.includes('+') && !r.wire.value.includes('+') ? r.replacement.replace(/ /g, '+') : r.replacement;
      });
    }
    return [out, wires];
  }

  // Redact a request in place. Returns the set of wire ids that were scrubbed.
  // request: { url, headers: [[name, value]...], body, contentEncoding, contentType }
  redactRequest(request) {
    const scrubbed = new Set();
    const apply = (text, form) => {
      const [out, wires] = this.redactText(text, form);
      for (const id of wires) scrubbed.add(id);
      return out;
    };

    request.url = apply(request.url, true);
    request.headers = request.headers.map(([name, value]) => [name, name[0] === ':' ? value : apply(String(value), true)]);

    if (request.body && request.body.length) {
      const { data, encoding, undecoded } = decodeBody(request.body, request.contentEncoding);
      if (!undecoded) {
        const before = data.toString('latin1');
        const after = apply(before, String(request.contentType || '').toLowerCase().includes('x-www-form-urlencoded'));
        if (after !== before) {
          request.body = encodeBody(Buffer.from(after, 'latin1'), encoding);
          request.bodyChanged = true;
        }
      }
    }
    return scrubbed;
  }
}

module.exports = { Scanner, decodeBody, encodeBody, decodeGrpc, safeDecodeURIComponent, AUTH_HEADER, CREDENTIAL_KEY, ID_KEY };
