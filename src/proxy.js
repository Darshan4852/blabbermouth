'use strict';
// The intercepting proxy.
//
// A child process is pointed here through HTTP(S)_PROXY. Plain HTTP requests
// are forwarded and inspected directly. For CONNECT tunnels we peek at the
// first bytes: TLS is terminated with a certificate minted by the ephemeral
// CA, the decrypted HTTP/1.1 or HTTP/2 requests are inspected, and each one
// is re-issued to the real server over a normally verified TLS connection.
// Anything we cannot or should not open (non-TLS protocols, clients that
// refuse our certificate) is tunnelled untouched and reported as opaque.

const http = require('node:http');
const https = require('node:https');
const http2 = require('node:http2');
const net = require('node:net');
const tls = require('node:tls');
const { EventEmitter } = require('node:events');
const { categorize } = require('./hosts');
const { WsFrameReader } = require('./ws');
const { proxyFor, connectThrough } = require('./upstream');

const HOP_BY_HOP = new Set([
  'connection', 'proxy-connection', 'proxy-authorization', 'proxy-authenticate', 'keep-alive', 'te', 'trailer',
  'transfer-encoding', 'upgrade',
]);
const H2_FORBIDDEN = new Set(['connection', 'proxy-connection', 'keep-alive', 'transfer-encoding', 'upgrade', 'host', 'http2-settings']);

const noop = () => {};

// What an error is called in the report: the code for ordinary network
// errors (ECONNREFUSED), the sentence for ones blabbermouth made itself.
function errorText(err) {
  if (!err) return 'error';
  if (err.blabMessage) return err.message;
  return err.code || err.message || String(err);
}

function headerPairs(rawHeaders) {
  const pairs = [];
  for (let i = 0; i + 1 < rawHeaders.length; i += 2) pairs.push([rawHeaders[i], rawHeaders[i + 1]]);
  return pairs;
}

function getHeader(pairs, name) {
  for (const [n, v] of pairs) if (n.toLowerCase() === name) return v;
  return undefined;
}

function setHeader(pairs, name, value) {
  const out = pairs.filter(([n]) => n.toLowerCase() !== name.toLowerCase());
  out.push([name, value]);
  return out;
}

function parseAuthority(authority, defaultPort) {
  const m = /^\[([^\]]+)\](?::(\d+))?$/.exec(authority) || /^([^:]*)(?::(\d+))?$/.exec(authority);
  if (!m) return { host: authority, port: defaultPort };
  return { host: m[1], port: m[2] ? Number(m[2]) : defaultPort };
}

// Answer a raw socket (one the HTTP server has handed over, after CONNECT or
// Upgrade) and close it. Nobody reads such a socket, so the client's own
// hang-up would never be noticed: drain what it sends, and do not wait long.
function refuse(socket, response) {
  socket.on('error', noop);
  socket.resume();
  socket.end(response);
  socket.once('end', () => socket.destroy());
  setTimeout(() => socket.destroy(), 2000).unref();
}

// Per-host memory that a misbehaving client could otherwise grow forever.
const MAX_HOST_ENTRIES = 2000;
function capSet(map, key, value) {
  map.delete(key);
  if (map.size >= MAX_HOST_ENTRIES) map.delete(map.keys().next().value);
  map.set(key, value);
}

// A CONNECT target we are willing to dial. Anything else would make
// net.connect throw (ports outside 1-65535) or is not a host name at all.
function validTarget({ host, port }) {
  return (
    typeof host === 'string' && host.length > 0 && host.length <= 255 && !/[\s\x00-\x1f\x7f/\\@]/.test(host) &&
    (!host.includes(':') || net.isIP(host) === 6) &&
    Number.isInteger(port) && port >= 1 && port <= 65535
  );
}

function hostMatches(host, patterns) {
  if (!patterns) return false;
  const h = host.toLowerCase();
  for (const raw of patterns) {
    const p = String(raw).toLowerCase().trim();
    if (!p) continue;
    if (p === '*' || p === h) return true;
    if (p.startsWith('*.') && h.endsWith(p.slice(1))) return true;
    if (p.startsWith('.') && (h.endsWith(p) || h === p.slice(1))) return true;
  }
  return false;
}

function headerBytes(method, path, pairs) {
  let n = method.length + path.length + 12;
  for (const [name, value] of pairs) n += name.length + String(value).length + 4;
  return n;
}

// Collects the first `limit` bytes of a stream while counting all of them.
class Capture {
  constructor(limit) {
    this.limit = limit;
    this.chunks = [];
    this.size = 0;
    this.total = 0;
    this.truncated = false;
  }

  push(chunk) {
    this.total += chunk.length;
    const room = this.limit - this.size;
    if (room <= 0) {
      this.truncated = true;
      return;
    }
    const part = chunk.length <= room ? chunk : chunk.subarray(0, room);
    this.chunks.push(part);
    this.size += part.length;
    if (part.length < chunk.length) this.truncated = true;
  }

  buffer() {
    return this.chunks.length === 1 ? this.chunks[0] : Buffer.concat(this.chunks, this.size);
  }
}

class BlabProxy extends EventEmitter {
  constructor(options = {}) {
    super();
    this.ca = options.ca || null;
    this.scanner = options.scanner || null;
    this.intercept = options.intercept !== false && !!this.ca;
    this.enableH2 = options.h2 !== false;
    this.scanLimit = options.scanLimit ?? 4 * 1024 * 1024;
    this.bufferLimit = options.bufferLimit ?? 32 * 1024 * 1024;
    this.keepBodies = options.keepBodies || 0;
    this.h2IdleMs = options.h2IdleMs ?? 60000; // close silent HTTP/2 client sessions after this
    this.policy = { redact: false, block: false, allow: null, deny: null, ...(options.policy || {}) };
    this.upstreamTls = {};
    if (options.upstreamCa) this.upstreamTls.ca = options.upstreamCa;
    if (options.insecure) this.upstreamTls.rejectUnauthorized = false;
    this.passthrough = [...(options.passthrough || [])];
    this.resolveClient = options.resolveClient || null;
    this.shouldBypassClient = options.shouldBypassClient || null;
    this.connectOverride = options.connectOverride || null; // tests: (host, port) -> { host, port }
    // The proxy that connections to real servers go through, when the
    // network only lets them out that way (see upstream.js).
    this.upstream = options.upstream || null;

    this.records = [];
    this.maxRecords = options.maxRecords ?? 10000; // finished exchanges kept in detail
    this.droppedRecords = 0;
    this.rejected = new Map(); // host -> reason a client refused interception
    this._softFails = new Map();
    this._seq = 0;
    this._open = new Set();
    this._sockets = new Set();
    this._h1Only = new Set(); // origins known not to speak HTTP/2
    this._upstreams = new WeakMap(); // client connection -> its upstream connections
    this._liveUpstreams = new Set();
    this._h2Meta = new WeakMap();

    this.h1 = http.createServer();
    this.h1.requestTimeout = 0;
    this.h1.headersTimeout = 0;
    this.h1.timeout = 0;
    this.h1.keepAliveTimeout = 120000;
    this.internalErrors = 0;
    this.h1.on('request', (req, res) => this._guard(() => this._onRequest(req, res), res));
    this.h1.on('connect', (req, socket, head) => this._guard(() => this._onConnect(req, socket, head), socket));
    this.h1.on('upgrade', (req, socket, head) => this._guard(() => this._onUpgrade(req, socket, head), socket));
    this.h1.on('clientError', (err, socket) => socket.destroy());
    this.h1.on('connection', (socket) => this._track(socket));

    this.h2 = http2.createServer({ maxSessionMemory: 64 });
    this.h2.on('session', (session) => {
      const meta = session.socket.blab;
      this._h2Meta.set(session, meta);
      // A client that sends its HTTP/2 settings has accepted our certificate,
      // whether or not it goes on to make a request.
      if (meta) session.once('remoteSettings', () => { meta.spoke = true; });
      session.on('error', noop);
      // A session closed for a protocol error stops reading its socket but
      // does not close it, when the socket was handed to it as ours are.
      session.once('close', () => {
        if (meta && meta.socket) meta.socket.destroy();
      });
      // Nor does it notice the client hanging up once it has started reading
      // (Node gives no event for that). So a session with no request in
      // flight for a while is closed, politely, with a GOAWAY; clients
      // reconnect when they need to, and nginx does the same. (Node's own
      // session timeout is not used: it keeps closed sessions in memory
      // until it fires.)
      if (this.h2IdleMs > 0) {
        let streams = 0;
        let idle = null;
        const arm = () => {
          clearTimeout(idle);
          if (streams > 0 || session.closed || session.destroyed) return;
          idle = setTimeout(() => {
            if (streams === 0 && !session.closed && !session.destroyed) session.close();
          }, this.h2IdleMs);
          idle.unref();
        };
        session.on('stream', (stream) => {
          streams++;
          clearTimeout(idle);
          stream.once('close', () => {
            streams--;
            arm();
          });
        });
        session.once('close', () => clearTimeout(idle));
        arm();
      }
    });
    this.h2.on('request', (req, res) => this._guard(() => this._onRequest(req, res), res));
    this.h2.on('sessionError', noop);
    this.h2.on('error', noop);
  }

  listen(port = 0, host = '127.0.0.1') {
    return new Promise((resolve, reject) => {
      this.h1.once('error', reject);
      this.h1.listen(port, host, () => {
        this.h1.removeListener('error', reject);
        this.port = this.h1.address().port;
        this.url = `http://127.0.0.1:${this.port}`;
        resolve(this.port);
      });
    });
  }

  // Mark every in-flight exchange as finished (used when the child exits
  // while a streaming response is still open).
  flush() {
    for (const record of [...this._open]) {
      record.incomplete = true;
      this._finish(record);
    }
  }

  async close() {
    this.flush();
    for (const upstream of [...this._liveUpstreams]) this._releaseUpstream(upstream);
    for (const socket of this._sockets) socket.destroy();
    if (this.h1.closeAllConnections) this.h1.closeAllConnections();
    await new Promise((resolve) => this.h1.close(() => resolve()));
    await new Promise((resolve) => this.h2.close(() => resolve()));
  }

  // A bug in handling one connection must cost that connection, not the
  // session: the proxy shares a process with the report, and the program
  // being watched loses its network if the proxy goes away.
  _guard(fn, conn) {
    const fail = (err) => {
      this.internalErrors++;
      this.emit('internal-error', err);
      try {
        if (conn && typeof conn.destroy === 'function') conn.destroy();
        else if (conn && conn.stream) conn.stream.destroy();
      } catch {
        /* already gone */
      }
    };
    try {
      const result = fn();
      if (result && typeof result.catch === 'function') result.catch(fail);
    } catch (err) {
      fail(err);
    }
  }

  _track(socket) {
    this._sockets.add(socket);
    socket.once('close', () => this._sockets.delete(socket));
  }

  // --- records ------------------------------------------------------------

  _newRecord(fields) {
    if (this.scanner && fields.path) fields.path = this.scanner.mask(fields.path);
    const record = {
      id: ++this._seq,
      t0: Date.now(),
      dur: null,
      protocol: 'https',
      httpVersion: '1.1',
      method: 'GET',
      host: '',
      port: 0,
      path: '/',
      status: null,
      reqBytes: 0,
      resBytes: 0,
      reqContentType: '',
      resContentType: '',
      category: 'other',
      client: null,
      inspected: true,
      findings: [],
      ids: [],
      blocked: false,
      redacted: 0,
      note: undefined,
      error: undefined,
      ...fields,
    };
    record.category = categorize(record.host);
    this.records.push(record);
    this._open.add(record);
    this.emit('start', record);
    return record;
  }

  _finish(record) {
    if (!this._open.delete(record)) return;
    record.dur = Date.now() - record.t0;
    this.emit('record', record);
    // A session can run for days. The totals live in whoever listens to
    // 'record'; the per-request detail kept here is the most recent part.
    if (this.records.length > this.maxRecords * 1.25) {
      const keepFrom = this.records.length - this.maxRecords;
      const kept = this.records.filter((r, index) => index >= keepFrom || this._open.has(r));
      this.droppedRecords += this.records.length - kept.length;
      this.records = kept;
    }
  }

  // --- upstream connections ------------------------------------------------
  //
  // Connections to real servers belong to the client connection they serve:
  // one client connection, its own upstream connections, closed together.
  // That is what the client would have done without a proxy, it keeps one
  // program's connections apart from another's, and it bounds what we hold
  // open by what the client holds open.

  _upstreamFor(req) {
    const owner = req.stream && req.stream.session ? req.stream.session : req.socket;
    let upstream = this._upstreams.get(owner);
    if (!upstream) {
      upstream = { http: null, https: null, h2: new Map(), active: 0, closed: false, timer: null };
      this._upstreams.set(owner, upstream);
      this._liveUpstreams.add(upstream);
      const onClose = () => {
        upstream.closed = true;
        if (upstream.active === 0) return this._releaseUpstream(upstream);
        // Requests the client did not wait for get a little time to finish.
        upstream.timer = setTimeout(() => this._releaseUpstream(upstream), 12000);
        upstream.timer.unref();
        return undefined;
      };
      owner.once('close', onClose);
      // The client may already be gone by the time we get here; in that case
      // the event has passed and would never be seen.
      if (owner.destroyed || owner.closed) setImmediate(onClose);
    }
    return upstream;
  }

  _agentFor(upstream, isTls) {
    const key = isTls ? 'https' : 'http';
    if (!upstream[key]) {
      const agent = new (isTls ? https : http).Agent({ keepAlive: true, maxFreeSockets: 4 });
      if (isTls && this.upstream) {
        // HTTPS through the upstream proxy: a CONNECT tunnel first, then TLS
        // inside it. (Plain HTTP is sent to the proxy as it is; see _openH1.)
        const direct = agent.createConnection.bind(agent);
        agent.createConnection = (options, callback) => {
          const via = this._via(options.blabHost || options.host, options.port, 'https');
          if (!via) return direct(options, callback);
          connectThrough(via, options.host, options.port, (err, raw) => {
            if (err) return callback(err);
            this._track(raw);
            const socket = tls.connect({ ...options, socket: raw });
            return callback(null, socket);
          });
          return undefined;
        };
      }
      upstream[key] = agent;
    }
    return upstream[key];
  }

  _releaseUpstream(upstream) {
    clearTimeout(upstream.timer);
    if (upstream.http) upstream.http.destroy();
    if (upstream.https) upstream.https.destroy();
    for (const pending of upstream.h2.values()) {
      Promise.resolve(pending).then((session) => session && !session.error && session.destroy(), noop);
    }
    upstream.h2.clear();
    this._liveUpstreams.delete(upstream);
  }

  // Scanning must never be the reason a request fails.
  _scan(request, record) {
    try {
      return this.scanner.scanRequest(request);
    } catch (err) {
      if (record) record.note = `scan failed: ${err.message}`;
      return { findings: [], ids: [] };
    }
  }

  _redact(request, record) {
    try {
      return this.scanner.redactRequest(request);
    } catch (err) {
      if (record) record.note = `redaction failed: ${err.message}`;
      return new Set();
    }
  }

  _hostVerdict(host) {
    if (hostMatches(host, this.policy.deny)) return `host ${host} is on the deny list`;
    if (this.policy.allow && this.policy.allow.length && !hostMatches(host, this.policy.allow)) return `host ${host} is not on the allow list`;
    return null;
  }

  _connectTarget(host, port) {
    return this.connectOverride ? this.connectOverride(host, port) || { host, port } : { host, port };
  }

  // The upstream proxy to reach host:port through, or null to connect
  // directly. Rerouted hosts (the demo, tests) are always reached directly.
  _via(host, port, scheme) {
    if (!this.upstream || this.connectOverride) return null;
    return proxyFor(this.upstream, host, port, scheme);
  }

  // A plain TCP connection to host:port, directly or through the upstream
  // proxy. callback(err, socket) once it is connected.
  _dial(host, port, scheme, callback) {
    const via = this._via(host, port, scheme);
    if (via) {
      const raw = connectThrough(via, host, port, callback);
      this._track(raw);
      return raw;
    }
    const target = this._connectTarget(host, port);
    const socket = net.connect(target.port, target.host);
    this._track(socket);
    const onError = (err) => callback(err);
    socket.once('error', onError);
    socket.once('connect', () => {
      socket.removeListener('error', onError);
      callback(null, socket);
    });
    return socket;
  }

  // The same for TLS: callback(err, tlsSocket) once the handshake is done.
  _dialTls(host, port, tlsOptions, callback) {
    let settled = false;
    const settle = (err, socket) => {
      if (settled) return;
      settled = true;
      callback(err, socket);
    };
    const handshake = (socket) => {
      this._track(socket);
      const onError = (err) => {
        socket.destroy();
        settle(err);
      };
      socket.once('error', onError);
      socket.once('secureConnect', () => {
        socket.removeListener('error', onError);
        settle(null, socket);
      });
    };
    const via = this._via(host, port, 'https');
    if (!via) {
      const target = this._connectTarget(host, port);
      const socket = tls.connect({ host: target.host, port: target.port, ...tlsOptions });
      handshake(socket);
      return { destroy: () => socket.destroy() };
    }
    let cancelled = false;
    let tlsSocket = null;
    const raw = connectThrough(via, host, port, (err, connected) => {
      if (err) return settle(err);
      if (cancelled) return connected.destroy();
      tlsSocket = tls.connect({ ...tlsOptions, socket: connected });
      return handshake(tlsSocket);
    });
    this._track(raw);
    return {
      destroy: () => {
        cancelled = true;
        raw.destroy();
        if (tlsSocket) tlsSocket.destroy();
      },
    };
  }

  async _clientOf(socket) {
    if (!this.resolveClient || !socket) return null;
    if (socket.blabClient === undefined) {
      const lookup = Promise.resolve()
        .then(() => this.resolveClient(socket.remotePort))
        .catch(() => null);
      const timeout = new Promise((resolve) => setTimeout(resolve, 1500, null).unref());
      socket.blabClient = Promise.race([lookup, timeout]);
    }
    return socket.blabClient;
  }

  // --- CONNECT tunnels ----------------------------------------------------

  _onConnect(req, socket, head) {
    socket.on('error', noop);
    const { host, port } = parseAuthority(req.url, 443);
    if (!validTarget({ host, port })) {
      refuse(socket, 'HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nblabbermouth: not a host and port\n');
      return;
    }
    const meta = { host, port, tls: false, sni: null, client: null };

    const verdict = this._hostVerdict(host);
    if (verdict) {
      const record = this._newRecord({ protocol: 'tunnel', method: 'CONNECT', host, port, path: '', inspected: false, blocked: true, note: verdict });
      refuse(socket, `HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nblabbermouth: ${verdict}\n`);
      this._clientOf(socket).then((client) => {
        record.client = client;
        this._finish(record);
      });
      return;
    }

    socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
    if (head && head.length) socket.unshift(head);

    let decided = false;
    const decide = async (first) => {
      if (decided) return;
      decided = true;
      clearTimeout(timer);
      socket.removeListener('readable', onReadable);
      socket.pause();
      meta.client = await this._clientOf(socket);
      if (socket.destroyed) return;

      const isTls = first && first.length >= 3 && first[0] === 0x16 && first[1] === 0x03;
      const looksHttp = first && /^[A-Z]{3,8} \S/.test(first.subarray(0, 12).toString('latin1'));

      if (isTls) {
        let reason = null;
        if (!this.intercept) reason = 'interception is off';
        else if (hostMatches(host, this.passthrough)) reason = 'host is on the passthrough list';
        else if (this.rejected.has(host)) reason = this.rejected.get(host);
        else if (this.shouldBypassClient) reason = this.shouldBypassClient(meta.client, host) || null;
        if (reason) this._tunnel(socket, meta, reason);
        else this._terminateTls(socket, meta);
      } else if (looksHttp) {
        socket.blab = meta;
        this.h1.emit('connection', socket);
        socket.resume();
      } else {
        this._tunnel(socket, meta, first ? 'not HTTP or TLS' : 'client sent nothing first');
      }
    };

    const onReadable = () => {
      const chunk = socket.read();
      if (!chunk) return;
      socket.unshift(chunk);
      this._guard(() => decide(chunk), socket);
    };
    socket.on('readable', onReadable);
    // Server-speaks-first protocols never send a first byte; just tunnel them.
    const timer = setTimeout(() => this._guard(() => decide(null), socket), 2000);
    socket.once('close', () => clearTimeout(timer));
    socket.once('end', () => {
      if (!decided) socket.destroy(); // the client gave up before saying anything
    });
  }

  _terminateTls(socket, meta) {
    meta.tls = true;
    const tlsSocket = new tls.TLSSocket(socket, {
      isServer: true,
      secureContext: this.ca.contextFor(meta.host),
      SNICallback: (servername, callback) => {
        meta.sni = servername;
        callback(null, this.ca.contextFor(servername));
      },
      ALPNProtocols: this.enableH2 ? ['h2', 'http/1.1'] : ['http/1.1'],
    });
    tlsSocket.blab = meta;
    meta.socket = tlsSocket;
    this._track(tlsSocket);
    let secured = false;
    tlsSocket.on('error', (err) => {
      if (!secured) this._handshakeFailed(meta, err);
      tlsSocket.destroy();
    });
    // Sockets handed out by the HTTP server are half-open: when the client
    // hangs up mid-handshake nothing closes our side unless we do.
    tlsSocket.once('end', () => {
      if (!secured) return tlsSocket.destroy();
      // An HTTP/2 session on a socket handed to it this way does not react to
      // the client hanging up, and HTTP/2 clients never half-close on
      // purpose. Give in-flight writes a moment, then close. (The HTTP/1.1
      // server handles this itself.)
      if (tlsSocket.alpnProtocol === 'h2') setTimeout(() => tlsSocket.destroy(), 1000).unref();
      return undefined;
    });
    tlsSocket.once('close', () => {
      if (meta.failed) return;
      if (!secured) {
        this._handshakeFailed(meta, new Error('closed during TLS handshake'));
      } else if (meta.requests === 0 && !meta.spoke && Date.now() - meta.securedAt < 3000) {
        // Some clients (Node.js among them) check the certificate only after
        // the handshake and then just hang up, without a TLS alert.
        this._handshakeFailed(meta, new Error('hung up right after the TLS handshake without sending a request'));
      }
    });
    tlsSocket.once('secure', () => {
      secured = true;
      meta.securedAt = Date.now();
      meta.requests = 0;
      // A hand-made server socket never clears this flag; the HTTP/2 server
      // waits on it before reading.
      tlsSocket.secureConnecting = false;
      (tlsSocket.alpnProtocol === 'h2' ? this.h2 : this.h1).emit('connection', tlsSocket);
    });
  }

  // The client would not complete a TLS handshake with our certificate: it
  // pins certificates or ignores the CA environment variables. Remember that,
  // so the next connection to this host is tunnelled instead of broken.
  _handshakeFailed(meta, err) {
    if (meta.failed) return;
    meta.failed = true;
    const who = meta.client && meta.client.name ? meta.client.name : 'the client';
    const reason = `${who} refused the interception certificate`;
    // A TLS alert is an unambiguous refusal. A bare disconnect can also be a
    // cancelled request, so it takes two of those to stop intercepting.
    const explicit = err && /ALERT|CERTIFICATE|UNKNOWN_CA/i.test(String(err.code || ''));
    const strikes = (this._softFails.get(meta.host) || 0) + 1;
    capSet(this._softFails, meta.host, strikes);
    if (explicit || strikes >= 2) capSet(this.rejected, meta.host, reason);
    const record = this._newRecord({
      protocol: 'tunnel', method: 'CONNECT', host: meta.host, port: meta.port, path: '', inspected: false,
      client: meta.client, error: reason, note: err && (err.code || err.message), rejected: true,
    });
    this._finish(record);
    this.emit('rejected', { host: meta.host, client: meta.client, error: err, learned: this.rejected.has(meta.host) });
  }

  _tunnel(socket, meta, reason) {
    const record = this._newRecord({
      protocol: 'tunnel', method: 'CONNECT', host: meta.host, port: meta.port, path: '', inspected: false,
      client: meta.client, note: reason,
    });
    let upstream = null;
    let closed = false;
    const done = () => {
      if (closed) return;
      closed = true;
      socket.destroy();
      if (upstream) upstream.destroy();
      this._finish(record);
    };
    socket.on('error', done);
    socket.on('close', done);
    const pending = this._dial(meta.host, meta.port, 'https', (err, connected) => {
      if (closed) return connected && connected.destroy();
      if (err) {
        record.error = errorText(err);
        record.unreachable = true;
        return done();
      }
      upstream = connected;
      upstream.on('error', (e) => {
        record.error = errorText(e);
        done();
      });
      upstream.on('close', done);
      // The byte counters are attached in the same tick as the pipes: a
      // 'data' listener added any earlier would start the socket flowing and
      // swallow the bytes we peeked at before the upstream was ready.
      socket.on('data', (chunk) => (record.reqBytes += chunk.length));
      upstream.on('data', (chunk) => (record.resBytes += chunk.length));
      socket.pipe(upstream);
      upstream.pipe(socket);
      return undefined;
    });
    // If the client leaves while we are still connecting, stop connecting.
    socket.once('close', () => {
      if (!upstream) pending.destroy();
    });
  }

  // --- HTTP requests ------------------------------------------------------

  _metaOf(req) {
    if (req.stream && req.stream.session) return this._h2Meta.get(req.stream.session) || null;
    return (req.socket && req.socket.blab) || null;
  }

  // Work out where a request is going. Returns null for a request aimed at
  // the proxy itself.
  _targetOf(req, meta, isH2) {
    const url = req.url || '/';
    if (meta) {
      const scheme = meta.tls ? 'https' : 'http';
      let path = url;
      if (/^https?:\/\//i.test(url)) {
        const u = new URL(url);
        path = u.pathname + u.search;
      }
      const authority = (isH2 ? req.authority : req.headers.host) || meta.host;
      return { scheme, host: meta.host, port: meta.port, path, authority, sni: meta.sni };
    }
    if (!/^https?:\/\//i.test(url)) return null;
    const u = new URL(url);
    const scheme = u.protocol === 'https:' ? 'https' : 'http';
    const host = u.hostname.replace(/^\[|\]$/g, '');
    return {
      scheme,
      host,
      port: u.port ? Number(u.port) : scheme === 'https' ? 443 : 80,
      path: u.pathname + u.search,
      authority: u.host,
      sni: null,
    };
  }

  async _onRequest(req, res) {
    const isH2 = req.httpVersionMajor === 2;
    const meta = this._metaOf(req);
    let target;
    try {
      target = this._targetOf(req, meta, isH2);
    } catch {
      target = undefined;
    }
    if (target === undefined) return this._reply(res, isH2, 400, 'blabbermouth: could not parse the request target\n');
    if (target === null) {
      return this._reply(res, isH2, 404, 'This is the blabbermouth proxy. Point HTTP_PROXY / HTTPS_PROXY at it; there is nothing to browse here.\n');
    }
    if (this.port && target.port === this.port && (target.host === '127.0.0.1' || target.host === 'localhost')) {
      return this._reply(res, isH2, 508, 'blabbermouth: refusing to proxy to itself\n');
    }

    if (meta) meta.requests = (meta.requests || 0) + 1;
    const record = this._newRecord({
      protocol: target.scheme,
      httpVersion: isH2 ? '2' : req.httpVersion,
      method: req.method,
      host: target.host,
      port: target.port,
      path: target.path,
      client: meta ? meta.client : null,
    });
    // Looked up before forwarding, while the connection is certainly still open.
    if (!meta) record.client = await this._clientOf(req.socket);

    try {
      await this._exchange(req, res, { record, target, isH2 });
    } catch (err) {
      this._fail(res, isH2, record, err);
    }
  }

  async _exchange(req, res, { record, target, isH2 }) {
    // The client can vanish while we are still deciding what to do; remember
    // it, so the real handler (installed further down) does not miss it.
    let closedEarly = false;
    const noteEarlyClose = () => {
      closedEarly = true;
    };
    res.on('close', noteEarlyClose);

    let headers = headerPairs(req.rawHeaders).filter(([name]) => name[0] !== ':');
    const listed = String(getHeader(headers, 'connection') || '').toLowerCase().split(',').map((s) => s.trim());
    const grpcLike = /^application\/(grpc|connect\+)/i.test(getHeader(headers, 'content-type') || '');
    headers = headers.filter(([name, value]) => {
      const n = name.toLowerCase();
      if (n === 'te') return isH2 && String(value).toLowerCase() === 'trailers';
      if (n === 'expect') return false; // Node already answered 100-continue for us
      return !HOP_BY_HOP.has(n) && !listed.includes(n);
    });
    if (!getHeader(headers, 'host')) headers.unshift(['Host', target.authority]);

    record.reqContentType = getHeader(headers, 'content-type') || '';
    const contentLength = Number(getHeader(headers, 'content-length'));
    const hasBody = isH2 ? !req.stream.endAfterHeaders : contentLength > 0 || req.headers['transfer-encoding'] !== undefined;

    const verdict = this._hostVerdict(target.host);
    if (verdict) return this._block(req, res, isH2, record, verdict);

    const request = {
      host: target.host,
      category: record.category,
      url: target.path,
      headers,
      body: null,
      bodyTruncated: false,
      contentType: record.reqContentType,
      contentEncoding: getHeader(headers, 'content-encoding') || '',
      grpcEncoding: getHeader(headers, 'grpc-encoding') || '',
    };

    const active = this.scanner && (this.policy.redact || this.policy.block);
    let prefix = null; // body bytes read before forwarding started
    let bodyComplete = false;

    if (active) {
      // To redact or block we must see the body before it leaves, so read it
      // first. Streaming RPCs and oversized or slow bodies are forwarded as
      // they come, with only the URL and headers enforced.
      const bufferable = hasBody && !grpcLike && !(contentLength > this.bufferLimit);
      if (bufferable) {
        const read = await this._readBody(req, this.bufferLimit, 3000);
        prefix = read.data;
        bodyComplete = read.complete;
        if (!bodyComplete) record.note = 'body too large or too slow to hold back; forwarded without redaction';
      } else if (!hasBody) {
        bodyComplete = true;
        prefix = Buffer.alloc(0);
      }

      if (bodyComplete) request.body = prefix;
      const before = this._scan(request, record);
      let after = before;
      if (this.policy.redact) {
        const scrubbed = this._redact(request, record);
        if (scrubbed.size) {
          after = this._scan(request, record);
          const remaining = new Set(after.findings.map((f) => `${f.wire}|${f.encoding}|${f.where}|${f.detail}`));
          for (const finding of before.findings) {
            if (!remaining.has(`${finding.wire}|${finding.encoding}|${finding.where}|${finding.detail}`)) finding.redacted = true;
          }
          record.redacted = before.findings.filter((f) => f.redacted).length;
          headers = request.headers;
          target = { ...target, path: request.url };
          if (request.bodyChanged) {
            prefix = request.body;
            headers = setHeader(headers, 'Content-Length', String(prefix.length));
          }
        }
      }
      if (bodyComplete) {
        record.findings = before.findings;
        record.ids = before.ids;
        if (before.bodyNote) record.note = before.bodyNote;
      } else {
        record._early = before; // merged with the body scan once the stream ends
      }
      if (this.policy.block) {
        const leak = after.findings.find((f) => f.class === 'leak' && f.severity !== 'low');
        if (leak) {
          if (!bodyComplete) record.findings = before.findings;
          return this._block(req, res, isH2, record, `request would leak ${leak.label}`);
        }
      }
    }

    // Tee the body for scanning (and optional retention) as it streams.
    const capture = new Capture(Math.max(this.scanLimit, this.keepBodies));
    if (prefix && prefix.length) capture.push(prefix);
    let bodyEnded = false;
    const onBodyEnd = () => {
      if (bodyEnded) return;
      bodyEnded = true;
      record.reqBytes = headerBytes(req.method, target.path, headers) + capture.total;
      if (this.keepBodies && capture.size) record.reqBody = capture.buffer().subarray(0, this.keepBodies);
      if (!this.scanner || (active && bodyComplete)) return;
      setImmediate(() => {
        request.body = capture.size ? capture.buffer().subarray(0, this.scanLimit) : null;
        request.bodyTruncated = capture.total > this.scanLimit;
        request.headers = headers;
        const result = this._scan(request, record);
        // Findings that were scrubbed from the URL or headers before sending
        // are no longer in the request; keep them so the report can say so.
        const scrubbed = record._early ? record._early.findings.filter((f) => f.redacted) : [];
        record.findings = scrubbed.concat(result.findings);
        record.ids = result.ids;
        if (result.bodyNote && !record.note) record.note = result.bodyNote;
        delete record._early;
        record._scanned = true;
        if (record._done) this._finish(record);
      });
    };
    const needsScanWait = !!this.scanner && !(active && bodyComplete);
    let finish = () => {
      record._done = true;
      if (!needsScanWait || record._scanned) this._finish(record);
    };

    const pool = this._upstreamFor(req);
    pool.active++;
    let returned = false;
    const giveBack = () => {
      if (returned) return;
      returned = true;
      pool.active--;
      if (pool.closed && pool.active === 0) this._releaseUpstream(pool);
    };
    const finishRecord = finish;
    finish = () => {
      giveBack();
      finishRecord();
    };

    let upstream;
    try {
      const useH2 = isH2 && target.scheme === 'https';
      let session = useH2 ? await this._h2Session(target, pool) : null;
      if (session && !session.error && (session.closed || session.destroyed)) {
        pool.h2.delete(this._originOf(target));
        session = await this._h2Session(target, pool);
      }
      if (session && session.error) throw session.error;
      upstream = session ? this._openH2(session, req, target, headers) : this._openH1(req, target, headers, pool);
    } catch (err) {
      giveBack();
      throw err;
    }

    const sendBody = () => {
      if (prefix && prefix.length) upstream.write(prefix);
      if (bodyComplete) {
        upstream.end();
        onBodyEnd();
        return;
      }
      req.on('data', (chunk) => {
        capture.push(chunk);
        if (!upstream.write(chunk)) {
          req.pause();
          upstream.once('drain', () => req.resume());
        }
      });
      req.on('end', () => {
        upstream.end();
        onBodyEnd();
      });
      req.resume();
    };

    let responded = false;
    let clientGone = false;
    let lingerTimer = null;
    const onResponse = (status, statusMessage, responsePairs, body, trailers) => {
      responded = true;
      record.status = status;
      record.resContentType = getHeader(responsePairs, 'content-type') || '';
      record.resBytes = headerBytes('', '', responsePairs);
      if (clientGone) {
        // Nobody is waiting for the answer; note that it came and move on.
        clearTimeout(lingerTimer);
        body.on('error', noop);
        upstream.abort();
        return finish();
      }
      this._writeHead(res, isH2, status, statusMessage, responsePairs);
      if (res.flushHeaders) res.flushHeaders();
      body.on('data', (chunk) => {
        record.resBytes += chunk.length;
        if (!res.write(chunk)) {
          body.pause();
          res.once('drain', () => body.resume());
        }
      });
      body.on('end', () => {
        const t = trailers();
        if (t && Object.keys(t).length) {
          try {
            res.addTrailers(t);
          } catch {
            /* trailers are best effort */
          }
        }
        res.end();
        finish();
      });
      body.on('error', (err) => {
        if (!clientGone) record.error = err.code || err.message;
        res.destroy();
        finish();
      });
    };

    upstream.onResponse = onResponse;
    upstream.onError = (err) => {
      if (clientGone) {
        clearTimeout(lingerTimer);
        finish();
      } else if (!responded) {
        giveBack();
        this._fail(res, isH2, record, err);
      } else {
        record.error = record.error || err.code || err.message;
        res.destroy();
        finish();
      }
    };

    const onClientClose = () => {
      if (res.writableEnded || record._done) return;
      clientGone = true;
      record.incomplete = true;
      if (bodyEnded && !responded) {
        // The client sent its whole request and left without waiting for an
        // answer (a program flushing telemetry as it exits, say). Without a
        // proxy the server would still receive that request, so it does here
        // too: let it go through, for a little while at most.
        record.note = record.note || 'the client did not wait for the response';
        lingerTimer = setTimeout(() => upstream.abort(), 10000);
        lingerTimer.unref();
        return;
      }
      // Cancelled mid-upload or mid-download: stop the upstream side as well.
      upstream.abort();
      onBodyEnd();
      finish();
    };
    res.removeListener('close', noteEarlyClose);
    res.on('close', onClientClose);

    sendBody();
    if (closedEarly) onClientClose();
  }

  _readBody(req, limit, timeoutMs) {
    return new Promise((resolve) => {
      const chunks = [];
      let size = 0;
      let settled = false;
      const done = (complete) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        req.removeListener('data', onData);
        req.removeListener('end', onEnd);
        req.pause();
        resolve({ data: Buffer.concat(chunks, size), complete });
      };
      const onData = (chunk) => {
        chunks.push(chunk);
        size += chunk.length;
        if (size > limit) done(false);
      };
      const onEnd = () => done(true);
      const timer = setTimeout(() => done(false), timeoutMs);
      req.on('data', onData);
      req.on('end', onEnd);
      req.once('close', () => done(req.complete === true)); // the client hung up mid-body
    });
  }

  _openH1(req, target, headers, pool) {
    const isTls = target.scheme === 'https';
    const connectTo = this._connectTarget(target.host, target.port);
    // An object rather than a raw-header array: every supported Node version
    // accepts it. Names keep the spelling the client used; a header sent more
    // than once becomes a list, which Node writes out as separate lines.
    const headerObject = {};
    const spelling = new Map();
    for (const [name, value] of headers) {
      const lower = name.toLowerCase();
      if (!spelling.has(lower)) spelling.set(lower, name);
      const key = spelling.get(lower);
      headerObject[key] = key in headerObject ? [].concat(headerObject[key], value) : value;
    }
    const options = {
      host: connectTo.host,
      port: connectTo.port,
      method: req.method,
      path: target.path,
      headers: headerObject,
      setHost: false,
      agent: this._agentFor(pool, isTls),
    };
    if (isTls) {
      const servername = target.sni || (net.isIP(target.host) ? undefined : target.host);
      if (servername) options.servername = servername;
      Object.assign(options, this.upstreamTls);
      options.blabHost = target.host;
    } else {
      // Plain HTTP through the upstream proxy is sent to it in absolute form,
      // the way any client would.
      const via = this._via(target.host, target.port, 'http');
      if (via) {
        options.host = via.host;
        options.port = via.port;
        const hostPart = net.isIPv6(target.host) ? `[${target.host}]` : target.host;
        options.path = `http://${hostPart}${target.port === 80 ? '' : `:${target.port}`}${target.path}`;
        if (via.auth) options.headers = { ...headerObject, 'Proxy-Authorization': via.auth };
      }
    }
    const upReq = (isTls ? https : http).request(options);
    const handle = {
      write: (chunk) => upReq.write(chunk),
      end: () => upReq.end(),
      once: (event, fn) => upReq.once(event, fn),
      abort: () => upReq.destroy(),
      onResponse: noop,
      onError: noop,
    };
    upReq.on('response', (upRes) => {
      handle.onResponse(upRes.statusCode, upRes.statusMessage, headerPairs(upRes.rawHeaders), upRes, () => upRes.trailers);
    });
    upReq.on('error', (err) => handle.onError(err));
    return handle;
  }

  _openH2(session, req, target, headers) {
    const h2Headers = {
      ':method': req.method,
      ':path': target.path,
      ':scheme': 'https',
      ':authority': target.authority,
    };
    for (const [name, value] of headers) {
      const n = name.toLowerCase();
      if (H2_FORBIDDEN.has(n)) continue;
      if (n in h2Headers) h2Headers[n] = [].concat(h2Headers[n], value);
      else h2Headers[n] = value;
    }
    const stream = session.request(h2Headers, { endStream: false });
    let trailers = null;
    const handle = {
      write: (chunk) => stream.write(chunk),
      end: () => stream.end(),
      once: (event, fn) => stream.once(event, fn),
      abort: () => stream.close(http2.constants.NGHTTP2_CANCEL),
      onResponse: noop,
      onError: noop,
    };
    stream.on('trailers', (t) => {
      trailers = t;
    });
    stream.on('response', (responseHeaders) => {
      const pairs = [];
      for (const [name, value] of Object.entries(responseHeaders)) {
        if (name[0] === ':') continue;
        for (const v of [].concat(value)) pairs.push([name, v]);
      }
      handle.onResponse(Number(responseHeaders[':status']), '', pairs, stream, () => trailers);
    });
    stream.on('error', (err) => handle.onError(err));
    return handle;
  }

  _originOf(target) {
    const hostPart = net.isIPv6(target.host) ? `[${target.host}]` : target.host;
    return `https://${hostPart}:${target.port}`;
  }

  // One HTTP/2 session per origin, or null when the origin only speaks
  // HTTP/1.1.
  _h2Session(target, pool) {
    const origin = this._originOf(target);
    if (this._h1Only.has(origin)) return Promise.resolve(null);
    const cached = pool.h2.get(origin);
    if (cached) return cached;

    const promise = new Promise((resolve) => {
      const servername = target.sni || (net.isIP(target.host) ? undefined : target.host);
      this._dialTls(target.host, target.port, { servername, ALPNProtocols: ['h2', 'http/1.1'], ...this.upstreamTls }, (err, socket) => {
        if (err) {
          pool.h2.delete(origin);
          return resolve({ error: err });
        }
        socket.on('error', noop);
        if (socket.alpnProtocol !== 'h2') {
          this._h1Only.add(origin);
          pool.h2.delete(origin);
          socket.destroy();
          return resolve(null);
        }
        const session = http2.connect(origin, { createConnection: () => socket });
        const forget = () => {
          if (pool.h2.get(origin) === promise) pool.h2.delete(origin);
        };
        session.on('error', forget);
        session.on('close', forget);
        session.on('goaway', forget);
        resolve(session);
      });
    });
    pool.h2.set(origin, promise);
    return promise;
  }

  _writeHead(res, isH2, status, statusMessage, pairs) {
    if (isH2) {
      const headers = {};
      for (const [name, value] of pairs) {
        const n = name.toLowerCase();
        if (H2_FORBIDDEN.has(n)) continue;
        if (n in headers) headers[n] = [].concat(headers[n], value);
        else headers[n] = value;
      }
      res.writeHead(status, headers);
      return;
    }
    const flat = [];
    for (const [name, value] of pairs) {
      if (HOP_BY_HOP.has(name.toLowerCase())) continue;
      flat.push(name, value);
    }
    if (statusMessage) res.writeHead(status, statusMessage, flat);
    else res.writeHead(status, flat);
  }

  _reply(res, isH2, status, text, extraHeaders = {}) {
    try {
      const body = Buffer.from(text);
      res.writeHead(status, { 'content-type': 'text/plain; charset=utf-8', 'content-length': body.length, ...extraHeaders });
      res.end(body);
    } catch {
      res.destroy();
    }
  }

  _block(req, res, isH2, record, reason) {
    record.blocked = true;
    record.status = 403;
    record.note = reason;
    req.resume();
    this._reply(res, isH2, 403, `blabbermouth blocked this request: ${reason}\n`, { 'x-blabbermouth': 'blocked' });
    this._finish(record);
  }

  _fail(res, isH2, record, err) {
    const code = errorText(err);
    record.error = code;
    if (!record.status) record.unreachable = true; // no answer came: the server was never reached
    record.status = record.status || 502;
    if (!res.headersSent) {
      this._reply(res, isH2, 502, `blabbermouth could not reach ${record.host}: ${code}\n`, { 'x-blabbermouth': 'upstream-error' });
    } else {
      res.destroy();
    }
    this._finish(record);
  }

  // --- WebSocket / Upgrade ------------------------------------------------

  async _onUpgrade(req, socket, head) {
    socket.on('error', noop);
    const meta = socket.blab || null;
    let target;
    try {
      target = this._targetOf(req, meta, false);
    } catch {
      target = null;
    }
    if (!target) return refuse(socket, 'HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
    if (meta) meta.requests = (meta.requests || 0) + 1;

    const isTls = target.scheme === 'https';
    const record = this._newRecord({
      protocol: isTls ? 'wss' : 'ws',
      method: req.method,
      host: target.host,
      port: target.port,
      path: target.path,
      client: meta ? meta.client : await this._clientOf(socket),
    });

    let headers = headerPairs(req.rawHeaders).filter(([name]) => {
      const n = name.toLowerCase();
      if (n === 'proxy-connection' || n === 'proxy-authorization') return false;
      // Without the compression extension every frame stays readable.
      if (n === 'sec-websocket-extensions' && this.scanner) return false;
      return true;
    });

    const verdict = this._hostVerdict(target.host);
    const request = { host: target.host, category: record.category, url: target.path, headers, body: null, contentType: '' };
    let blockReason = verdict;
    if (this.scanner) {
      const before = this._scan(request, record);
      record.findings = before.findings;
      record.ids = before.ids;
      let after = before;
      if (this.policy.redact) {
        const scrubbed = this._redact(request, record);
        if (scrubbed.size) {
          after = this._scan(request, record);
          const remaining = new Set(after.findings.map((f) => `${f.wire}|${f.encoding}|${f.where}|${f.detail}`));
          for (const f of before.findings) if (!remaining.has(`${f.wire}|${f.encoding}|${f.where}|${f.detail}`)) f.redacted = true;
          record.redacted = before.findings.filter((f) => f.redacted).length;
          headers = request.headers;
          target = { ...target, path: request.url };
        }
      }
      if (!blockReason && this.policy.block) {
        const leak = after.findings.find((f) => f.class === 'leak' && f.severity !== 'low');
        if (leak) blockReason = `request would leak ${leak.label}`;
      }
    }
    if (blockReason) {
      record.blocked = true;
      record.status = 403;
      record.note = blockReason;
      refuse(socket, `HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nblabbermouth blocked this request: ${blockReason}\n`);
      return this._finish(record);
    }
    // The client may have hung up while we looked up who it was; its 'close'
    // event has then already passed and would never reach the handlers below.
    if (socket.destroyed) {
      record.note = 'the client went away before the connection was forwarded';
      return this._finish(record);
    }

    const servername = target.sni || (net.isIP(target.host) ? undefined : target.host);
    let upstream = null;

    const reader = this.scanner
      ? new WsFrameReader((payload) => {
          try {
            const result = this.scanner.scanRequest({ host: target.host, category: record.category, url: '', headers: [], body: payload, contentType: '' });
            for (const finding of result.findings) {
              finding.where = 'ws';
              const same = record.findings.find((f) => f.wire === finding.wire && f.encoding === finding.encoding && f.where === 'ws' && f.detail === finding.detail);
              if (same) same.count += finding.count;
              else record.findings.push(finding);
            }
            for (const id of result.ids) if (!record.ids.includes(id)) record.ids.push(id);
          } catch {
            /* scanning must never break the connection */
          }
        })
      : null;

    let closed = false;
    const done = (err) => {
      if (closed) return;
      closed = true;
      if (err && !record.status) record.error = errorText(err);
      socket.destroy();
      if (upstream) upstream.destroy();
      if (pending) pending.destroy();
      this._finish(record);
    };

    let upgraded = false;
    const onClientData = (chunk) => {
      record.reqBytes += chunk.length;
      if (reader && upgraded) reader.push(chunk);
    };
    socket.on('close', () => done());
    socket.on('error', done);
    // WebSocket has no use for half-closed connections. When the client hangs
    // up we close both sides; otherwise a server that ignores the half-close
    // keeps the pair, and the record, open forever. When the server hangs up,
    // what it sent is still delivered (pipe ends the client side), but the
    // client gets only a few seconds to close in turn.
    socket.once('end', () => done());

    const start = (err, connected) => {
      if (closed) return connected && connected.destroy();
      if (err) {
        record.unreachable = true;
        return done(err);
      }
      upstream = connected;
      let sawStatus = false;
      upstream.on('data', (chunk) => {
        record.resBytes += chunk.length;
        if (!sawStatus) {
          sawStatus = true;
          const m = /^HTTP\/1\.[01] (\d{3})/.exec(chunk.subarray(0, 16).toString('latin1'));
          if (m) record.status = Number(m[1]);
        }
      });
      upstream.on('error', done);
      upstream.on('close', () => done());
      upstream.once('end', () => setTimeout(() => done(), 5000).unref());

      let headText = `${req.method} ${target.path} HTTP/1.1\r\n`;
      for (const [name, value] of headers) headText += `${name}: ${value}\r\n`;
      upstream.write(headText + '\r\n');
      record.reqBytes += headText.length + 2;
      upgraded = true;
      if (head && head.length) {
        onClientData(head);
        upstream.write(head);
      }
      socket.on('data', onClientData);
      socket.pipe(upstream);
      upstream.pipe(socket);
      return undefined;
    };
    const pending = isTls
      ? this._dialTls(target.host, target.port, { servername, ALPNProtocols: ['http/1.1'], ...this.upstreamTls }, start)
      : this._dial(target.host, target.port, 'http', start);
  }
}

module.exports = { BlabProxy, hostMatches, parseAuthority, headerPairs, Capture };
