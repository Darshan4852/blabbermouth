'use strict';
// Which program made this connection?
//
// Every connection to the proxy comes from 127.0.0.1 with a unique source
// port. The operating system knows which process owns that port, so we ask
// it (netstat on macOS, ss on Linux, lsof as a fallback) and then walk up the
// process tree. That turns "a request leaked your email" into "curl, started
// by zsh, started by claude, leaked your email".

const fs = require('node:fs');
const path = require('node:path');
const { execFile } = require('node:child_process');

const GO_MAGIC = Buffer.from('\xff Go buildinf:', 'latin1');

function run(cmd, args, timeout = 1500) {
  return new Promise((resolve) => {
    execFile(cmd, args, { timeout, encoding: 'utf8', maxBuffer: 16 * 1024 * 1024, windowsHide: true }, (err, stdout) => {
      resolve(err && !stdout ? null : String(stdout));
    });
  });
}

// macOS: `netstat -anv -p tcp`. Returns Map(sourcePort -> { pid, name }).
function parseNetstat(output, proxyPort) {
  const owners = new Map();
  const line = /^tcp[46]\s+\d+\s+\d+\s+(\S+)\s+(\S+)\s+\S+\s+\d+\s+\d+\s+\d+\s+\d+\s+(.+?):(\d+)\s+[0-9a-f]{3,}\s/;
  for (const row of output.split('\n')) {
    const m = line.exec(row);
    if (!m) continue;
    const local = m[1];
    const foreign = m[2];
    if (!foreign.endsWith(`.${proxyPort}`)) continue;
    const port = Number(local.slice(local.lastIndexOf('.') + 1));
    if (port) owners.set(port, { pid: Number(m[4]), name: m[3].trim() });
  }
  return owners;
}

// Linux: `ss -H -t -n -p`. Returns Map(sourcePort -> { pid, name }).
function parseSs(output, proxyPort) {
  const owners = new Map();
  for (const row of output.split('\n')) {
    const cols = row.trim().split(/\s+/);
    // [state] recv-q send-q local peer users:(("name",pid=1,fd=3))
    const peerIndex = cols.findIndex((c) => c.endsWith(`:${proxyPort}`) && /^(127\.0\.0\.1|\[::1\]|\[::ffff:127\.0\.0\.1\])/.test(c));
    if (peerIndex < 1) continue;
    const local = cols[peerIndex - 1];
    const users = /users:\(\("([^"]+)",pid=(\d+)/.exec(row);
    const port = Number(local.slice(local.lastIndexOf(':') + 1));
    if (users && port) owners.set(port, { pid: Number(users[2]), name: users[1] });
  }
  return owners;
}

// Fallback for both: `lsof -nP -iTCP -sTCP:ESTABLISHED -F pcn`.
function parseLsof(output, proxyPort) {
  const owners = new Map();
  let pid = 0;
  let name = '';
  for (const row of output.split('\n')) {
    if (row[0] === 'p') pid = Number(row.slice(1));
    else if (row[0] === 'c') name = row.slice(1);
    else if (row[0] === 'n') {
      const m = /:(\d+)->[^>]*:(\d+)$/.exec(row);
      if (m && Number(m[2]) === proxyPort) owners.set(Number(m[1]), { pid, name });
    }
  }
  return owners;
}

// `ps -axo pid=,ppid=,comm=` -> Map(pid -> { ppid, comm }).
function parsePs(output) {
  const table = new Map();
  for (const row of output.split('\n')) {
    const m = /^\s*(\d+)\s+(\d+)\s+(.*\S)\s*$/.exec(row);
    if (m) table.set(Number(m[1]), { ppid: Number(m[2]), comm: m[3] });
  }
  return table;
}

function baseName(comm) {
  let name = String(comm).replace(/^-/, ''); // login shells show up as "-zsh"
  // A full path may contain spaces; anything else is a name, possibly followed
  // by a process title the program set for itself ("npm view left-pad").
  name = path.isAbsolute(name) ? path.basename(name) : name.split(' ')[0];
  return name || String(comm);
}

// ps often reports only a bare name ("gh"). Find the file it refers to the
// same way the shell would, so that it can be examined.
function resolveExecutable(comm, pathEnv = process.env.PATH || '') {
  const name = String(comm).replace(/^-/, '');
  if (path.isAbsolute(name)) return name;
  const bare = name.split(' ')[0];
  if (!bare || bare.includes('/')) return '';
  for (const dir of pathEnv.split(path.delimiter)) {
    if (!dir) continue;
    const candidate = path.join(dir, bare);
    try {
      if (fs.statSync(candidate).isFile()) return candidate;
    } catch {
      /* not in this directory */
    }
  }
  return '';
}

// Go embeds a build-info marker in every binary. On macOS, Go programs verify
// certificates through the system keychain and ignore SSL_CERT_FILE, so they
// can never be made to trust the ephemeral CA.
async function isGoBinary(file, maxBytes = 256 * 1024 * 1024) {
  let handle;
  try {
    handle = await fs.promises.open(file, 'r');
    const chunk = Buffer.allocUnsafe(1024 * 1024);
    let carry = Buffer.alloc(0);
    let position = 0;
    while (position < maxBytes) {
      const { bytesRead } = await handle.read(chunk, 0, chunk.length, position);
      if (bytesRead === 0) break;
      const window = Buffer.concat([carry, chunk.subarray(0, bytesRead)]);
      if (window.includes(GO_MAGIC)) return true;
      carry = Buffer.from(window.subarray(Math.max(0, window.length - GO_MAGIC.length)));
      position += bytesRead;
    }
    return false;
  } catch {
    return false;
  } finally {
    if (handle) await handle.close().catch(() => {});
  }
}

class ProcessResolver {
  constructor({ proxyPort, rootPid = null, selfPid = process.pid, platform = process.platform, pathEnv = process.env.PATH } = {}) {
    this.pathEnv = pathEnv;
    this.proxyPort = proxyPort;
    this.rootPid = rootPid;
    this.selfPid = selfPid;
    this.platform = platform;
    this._waiting = new Map(); // source port -> [resolve]
    this._timer = null;
    this._pids = new Map(); // pid -> client info
    this._go = new Map(); // executable path -> boolean
    this._broken = false;
  }

  // Resolve the client behind a source port: { pid, name, exe, chain, go }.
  lookup(port) {
    if (this._broken || !port) return Promise.resolve(null);
    return new Promise((resolve) => {
      const list = this._waiting.get(port) || [];
      list.push(resolve);
      this._waiting.set(port, list);
      // Lookups that arrive together share one round of system calls.
      if (!this._timer) this._timer = setTimeout(() => this._flush(), 3);
    });
  }

  async _owners() {
    if (this.platform === 'darwin') {
      const out = await run('netstat', ['-anv', '-p', 'tcp']);
      const owners = out ? parseNetstat(out, this.proxyPort) : new Map();
      if (owners.size) return owners;
    } else if (this.platform === 'linux') {
      const out = await run('ss', ['-H', '-t', '-n', '-p']);
      const owners = out ? parseSs(out, this.proxyPort) : new Map();
      if (owners.size) return owners;
    } else {
      return null;
    }
    const out = await run('lsof', ['-nP', `-iTCP:${this.proxyPort}`, '-sTCP:ESTABLISHED', '-F', 'pcn'], 3000);
    return out ? parseLsof(out, this.proxyPort) : null;
  }

  async _flush() {
    this._timer = null;
    const waiting = this._waiting;
    this._waiting = new Map();
    let owners = null;
    try {
      owners = await this._owners();
    } catch {
      owners = null;
    }
    if (owners === null) this._broken = true; // no usable tool on this system; stop trying

    let table = null;
    for (const [port, resolvers] of waiting) {
      let client = null;
      const owner = owners && owners.get(port);
      if (owner && owner.pid && owner.pid !== this.selfPid) {
        client = this._pids.get(owner.pid) || null;
        if (!client) {
          if (!table) table = parsePs((await run('ps', ['-axo', 'pid=,ppid=,comm='])) || '');
          client = await this._describe(owner, table);
          this._pids.set(owner.pid, client);
        }
      }
      for (const resolve of resolvers) resolve(client);
    }
  }

  async _describe(owner, table) {
    const row = table.get(owner.pid);
    let exe = row ? row.comm : '';
    if (this.platform === 'linux') {
      try {
        exe = fs.readlinkSync(`/proc/${owner.pid}/exe`);
      } catch {
        /* process already gone, or not ours to inspect */
      }
    }
    const name = exe ? baseName(exe) : owner.name;
    exe = resolveExecutable(exe || owner.name, this.pathEnv);

    // Walk up to the command we launched, so the report can show who started whom.
    const chain = [name];
    let pid = row ? row.ppid : 0;
    for (let depth = 0; pid > 1 && depth < 12; depth++) {
      if (pid === this.selfPid) break;
      const parent = table.get(pid);
      if (!parent) break;
      chain.push(baseName(parent.comm));
      if (pid === this.rootPid) break;
      pid = parent.ppid;
    }

    // Only macOS needs to know (see isGoBinary); elsewhere the scan is skipped.
    let go = false;
    if (this.platform === 'darwin' && exe && path.isAbsolute(exe)) {
      if (!this._go.has(exe)) this._go.set(exe, await isGoBinary(exe));
      go = this._go.get(exe);
    }
    return { pid: owner.pid, name, exe, chain, go, root: owner.pid === this.rootPid };
  }
}

module.exports = { ProcessResolver, parseNetstat, parseSs, parseLsof, parsePs, isGoBinary, baseName, resolveExecutable };
