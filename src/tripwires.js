'use strict';
// Tripwires: the personal values and secrets we look for in outgoing traffic.
//
// Everything here is read locally and stays in memory. Values are only ever
// compared against outgoing bytes; reports name the tripwire ("your git
// email", "NPM_TOKEN") and never print a secret's value.

const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFile } = require('node:child_process');
const { plainForms } = require('./spelling');

// kind -> default severity
const SEVERITY = {
  email: 'high',
  name: 'high',
  secret: 'high',
  custom: 'high',
  hostname: 'medium',
  device: 'medium',
  username: 'low',
  homedir: 'low',
  project: 'low',
};

const GENERIC_USERNAMES = new Set([
  'root', 'admin', 'administrator', 'user', 'ubuntu', 'debian', 'runner', 'node', 'dev', 'developer', 'test', 'guest',
  'vagrant', 'docker', 'ec2-user', 'app', 'build', 'jenkins', 'circleci', 'gitpod', 'codespace', 'vscode', 'home',
  'work', 'mac', 'default', 'system', 'nobody', 'www-data', 'git', 'pi', 'me',
]);
const GENERIC_HOSTNAMES = new Set([
  'localhost', 'macbook', 'macbook-pro', 'macbook-air', 'mac', 'imac', 'mac-mini', 'ubuntu', 'debian', 'raspberrypi',
  'desktop', 'laptop', 'server', 'docker-desktop', 'fedora', 'archlinux',
]);

// Env var names that look secret but are not.
const NOT_SECRET_ENV = /^(SSH_AUTH_SOCK|SSH_AGENT_PID|GPG_TTY|GPG_AGENT_INFO|XAUTHORITY|.*_SESSION_ID|XDG_SESSION_.*|SESSION_MANAGER|DBUS_SESSION_BUS_ADDRESS|SECURITYSESSIONID|TOKENIZERS_PARALLELISM|KEYTIMEOUT|.*KEYMAP.*|.*KEYBOARD.*|.*_PATH|.*_DIR|.*_FILE|.*_HOME|.*_SOCK|.*_SOCKET|.*_PORT|.*_HOST|.*_VERSION|.*_ENABLED|.*_DISABLED|.*_TIMEOUT|COLORTERM|LS_COLORS|.*_COLORS?|AUTHOR|.*_AUTHOR_NAME|.*_COMMITTER_NAME|PASSWORD_STORE_.*|.*_HELPER|.*_PROVIDER|.*_REGION|.*_PROFILE|.*_ENDPOINT|.*_API_BASE|.*_BASE_URL|.*_API_URL|.*_API_VERSION|.*_MODEL|.*_FORMAT|.*_TYPE|.*_MODE|.*_NAME|.*_KEY_ID|.*_KEYCHAIN.*|APPLE_.*|__CF.*|BLABBERMOUTH.*)$/i;
const SECRET_ENV = /(key|token|secret|passw|pwd|credential|auth|private|signature|bearer|cookie|apikey|dsn)/i;
const URL_ENV = /(url|uri|dsn|database|redis|mongo|postgres|mysql|amqp|broker|conn)/i;

const AWS_HOMES = ['amazonaws.com', 'amazonaws.com.cn', 'api.aws', 'on.aws'];

function sha(algorithm, value) {
  return crypto.createHash(algorithm).update(value).digest();
}

function looksSecret(value) {
  if (typeof value !== 'string') return false;
  const v = value.trim();
  if (v.length < 12 || v.length > 4096) return false;
  if (/\s/.test(v)) return false;
  if (/^(true|false|yes|no|on|off|null|none|undefined)$/i.test(v)) return false;
  if (/^[\d.,:_-]+$/.test(v)) return false; // numbers, versions, dates
  if (/^(\/|~\/|\.\.?\/|[a-z]:\\)/i.test(v)) return false; // paths
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(v)) return false; // URLs are handled separately
  if (new Set(v).size < 6) return false;
  return true;
}

// The password in scheme://user:password@host, if there is one worth watching.
function urlPassword(value) {
  try {
    const u = new URL(value);
    const pw = decodeURIComponent(u.password || '');
    return pw.length >= 8 ? pw : null;
  } catch {
    return null;
  }
}

// The host a URL points at, as the home of the secret inside it.
function homeOf(value) {
  try {
    const { hostname } = new URL(value);
    return hostname ? { homes: [hostname] } : {};
  } catch {
    return {};
  }
}

function parseDotenv(text) {
  const out = [];
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const m = /^(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*=\s*(.*)$/.exec(line);
    if (!m) continue;
    let value = m[2].trim();
    const quote = value[0];
    if ((quote === '"' || quote === "'" || quote === '`') && value.lastIndexOf(quote) > 0) {
      value = value.slice(1, value.lastIndexOf(quote));
    } else {
      value = value.replace(/\s+#.*$/, '');
    }
    out.push([m[1], value]);
  }
  return out;
}

function run(cmd, args, { timeout = 1500, cwd } = {}) {
  return new Promise((resolve) => {
    execFile(cmd, args, { timeout, cwd, encoding: 'utf8', windowsHide: true }, (err, stdout) => {
      resolve(err ? '' : String(stdout).trim());
    });
  });
}

function readIfExists(file, maxBytes = 256 * 1024) {
  try {
    const stat = fs.statSync(file);
    if (!stat.isFile() || stat.size > maxBytes) return null;
    return fs.readFileSync(file, 'utf8');
  } catch {
    return null;
  }
}

// --- encodings -------------------------------------------------------------

// The base64 text that must appear wherever `bytes` is embedded in a longer
// base64 stream, for each of the three possible alignments.
function base64Fragments(bytes) {
  const out = [];
  for (let offset = 0; offset < 3; offset++) {
    const padded = Buffer.concat([Buffer.alloc(offset), bytes]);
    let b64 = padded.toString('base64').replace(/=+$/, '');
    // Characters that also encode bits of neighbouring bytes are unknowable.
    const dropHead = offset === 0 ? 0 : offset + 1;
    const dropTail = padded.length % 3 === 0 ? 0 : 1;
    b64 = b64.slice(dropHead, b64.length - dropTail);
    if (b64.length >= 12) out.push(b64);
  }
  return out;
}

function addPattern(patterns, wire, bytes, encoding, options = {}) {
  if (!bytes || bytes.length < (options.minLength || 4)) return;
  patterns.push({ bytes, wire, encoding, caseSensitive: !!options.caseSensitive, boundary: !!options.boundary });
}

function addBase64(patterns, wire, value) {
  for (const fragment of base64Fragments(Buffer.from(value, 'utf8'))) {
    addPattern(patterns, wire, Buffer.from(fragment, 'ascii'), 'base64', { caseSensitive: true });
    const urlSafe = fragment.replace(/\+/g, '-').replace(/\//g, '_');
    if (urlSafe !== fragment) addPattern(patterns, wire, Buffer.from(urlSafe, 'ascii'), 'base64', { caseSensitive: true });
  }
}

function addDigests(patterns, wire, forms) {
  const seen = new Set();
  for (const form of forms) {
    for (const algorithm of ['md5', 'sha1', 'sha256']) {
      const digest = sha(algorithm, form);
      const hex = digest.toString('hex');
      if (seen.has(hex)) continue;
      seen.add(hex);
      addPattern(patterns, wire, Buffer.from(hex, 'ascii'), algorithm);
      if (algorithm === 'sha256') {
        const b64 = digest.toString('base64').replace(/=+$/, '');
        addPattern(patterns, wire, Buffer.from(b64, 'ascii'), algorithm, { caseSensitive: true });
        addPattern(patterns, wire, Buffer.from(b64.replace(/\+/g, '-').replace(/\//g, '_'), 'ascii'), algorithm, { caseSensitive: true });
      }
    }
  }
}

function caseForms(value) {
  return [...new Set([value, value.toLowerCase(), value.toUpperCase(), value.trim().toLowerCase()])];
}

// Turn tripwires into byte patterns for the matcher.
function buildPatterns(wires) {
  const patterns = [];
  for (const wire of wires) {
    const value = wire.value;
    const plain = Buffer.from(value, 'utf8');
    switch (wire.kind) {
      case 'email':
        addPattern(patterns, wire, plain, 'plain');
        addBase64(patterns, wire, value);
        if (value.toLowerCase() !== value) addBase64(patterns, wire, value.toLowerCase());
        addDigests(patterns, wire, caseForms(value));
        break;
      case 'name':
      case 'custom':
        addPattern(patterns, wire, plain, 'plain', { boundary: true });
        addBase64(patterns, wire, value);
        break;
      case 'username':
        addPattern(patterns, wire, plain, 'plain', { boundary: true });
        addDigests(patterns, wire, caseForms(value));
        break;
      case 'hostname':
        addPattern(patterns, wire, plain, 'plain', { boundary: true });
        addBase64(patterns, wire, value);
        addDigests(patterns, wire, caseForms(value));
        break;
      case 'homedir':
        addPattern(patterns, wire, plain, 'plain');
        if (value.includes('\\')) addPattern(patterns, wire, Buffer.from(value.replace(/\\/g, '\\\\'), 'utf8'), 'plain');
        addBase64(patterns, wire, value);
        break;
      case 'device': {
        // Other separators, or none, are the same identifier.
        const forms = new Set(caseForms(value));
        for (const spelling of plainForms(wire)) {
          addPattern(patterns, wire, Buffer.from(spelling, 'utf8'), 'plain', { boundary: true, ...(spelling === value ? {} : { minLength: 12 }) });
          for (const f of caseForms(spelling)) forms.add(f);
        }
        addDigests(patterns, wire, [...forms]);
        break;
      }
      case 'project':
        addPattern(patterns, wire, plain, 'plain', { boundary: true });
        addDigests(patterns, wire, caseForms(value));
        break;
      case 'secret':
        addPattern(patterns, wire, plain, 'plain', { caseSensitive: true, minLength: 8 });
        addBase64(patterns, wire, value);
        break;
      default:
        addPattern(patterns, wire, plain, 'plain');
    }
  }
  return patterns;
}

// --- collection ------------------------------------------------------------

class WireSet {
  constructor() {
    this.wires = [];
    this._seen = new Map();
  }

  add(kind, label, value, extra = {}) {
    if (typeof value !== 'string') return null;
    value = value.trim();
    if (!value) return null;
    const key = `${kind === 'secret' ? 'secret' : 'id'}:${kind === 'secret' ? value : value.toLowerCase()}`;
    const existing = this._seen.get(key);
    if (existing) {
      if (!existing.labels.includes(label)) existing.labels.push(label);
      // The same secret filed under two hosts belongs to both.
      if (extra.homes) existing.homes = [...new Set([...(existing.homes || []), ...extra.homes])];
      return existing;
    }
    const wire = {
      id: `w${this.wires.length + 1}`,
      kind,
      label,
      labels: [label],
      value,
      severity: extra.severity || SEVERITY[kind] || 'medium',
      ...extra,
    };
    this.wires.push(wire);
    this._seen.set(key, wire);
    return wire;
  }
}

function addSecretsFromPairs(set, pairs, source) {
  for (const [name, value] of pairs) {
    if (!value || NOT_SECRET_ENV.test(name)) continue;
    if (SECRET_ENV.test(name) && looksSecret(value)) {
      set.add('secret', `${name} (${source})`, value, { name });
    } else if (URL_ENV.test(name) || /^[a-z][a-z0-9+.-]*:\/\/[^/\s]*:[^/\s]*@/i.test(value)) {
      const pw = urlPassword(value);
      if (pw) set.add('secret', `password in ${name} (${source})`, pw, { name, ...(source === 'env' ? homeOf(value) : {}) });
    }
  }
}

function collectFileSecrets(set, home, cwd) {
  // .env files in the working directory
  let entries = [];
  try {
    entries = fs.readdirSync(cwd);
  } catch {
    /* unreadable cwd */
  }
  for (const entry of entries) {
    if (!/^\.env(\..+)?$/.test(entry) || /\.(example|sample|template|dist|defaults?)$/i.test(entry)) continue;
    const text = readIfExists(path.join(cwd, entry));
    if (text) addSecretsFromPairs(set, parseDotenv(text), entry);
  }

  const npmrc = readIfExists(path.join(home, '.npmrc'));
  if (npmrc) {
    // A token with no host in front belongs to the default registry.
    const registry = /^\s*registry\s*=\s*"?([^"\s]+)"?\s*$/m.exec(npmrc);
    const fallback = homeOf(registry ? registry[1] : 'https://registry.npmjs.org/');
    for (const m of npmrc.matchAll(/^\s*(\S*?):?_(authToken|auth|password)\s*=\s*"?([^"\s]+)"?\s*$/gm)) {
      if (!m[3].startsWith('${') && m[3].length >= 8) {
        set.add('secret', `npm ${m[2]} (~/.npmrc)`, m[3], { name: 'npm token', ...(m[1].startsWith('//') ? homeOf(`https:${m[1]}`) : fallback) });
      }
    }
  }

  const netrc = readIfExists(path.join(home, '.netrc'));
  if (netrc) {
    const tokens = netrc.split(/\s+/);
    let machine = 'default';
    for (let i = 0; i < tokens.length; i++) {
      if (tokens[i] === 'machine') machine = tokens[i + 1] || machine;
      if (tokens[i] === 'default') machine = 'default';
      if (tokens[i] === 'password' && tokens[i + 1] && tokens[i + 1].length >= 8) {
        set.add('secret', `password for ${machine} (~/.netrc)`, tokens[i + 1], { name: `netrc ${machine}`, ...(machine === 'default' ? {} : { homes: [machine] }) });
      }
    }
  }

  const gitCredentials = readIfExists(path.join(home, '.git-credentials'));
  if (gitCredentials) {
    for (const line of gitCredentials.split(/\r?\n/)) {
      const pw = urlPassword(line.trim());
      if (pw) {
        let host = 'git';
        try {
          host = new URL(line.trim()).host;
        } catch {
          /* keep default */
        }
        set.add('secret', `git credential for ${host} (~/.git-credentials)`, pw, { name: `git ${host}`, ...homeOf(line.trim()) });
      }
    }
  }

  const aws = readIfExists(path.join(home, '.aws', 'credentials'));
  if (aws) {
    let profile = 'default';
    for (const line of aws.split(/\r?\n/)) {
      const section = /^\s*\[(.+?)\]\s*$/.exec(line);
      if (section) profile = section[1];
      const kv = /^\s*(aws_secret_access_key|aws_session_token)\s*=\s*(\S+)\s*$/i.exec(line);
      if (kv && kv[2].length >= 16) set.add('secret', `${kv[1]} [${profile}] (~/.aws/credentials)`, kv[2], { name: kv[1], homes: AWS_HOMES });
    }
  }
}

function addMacAddresses(set) {
  const seen = new Set();
  for (const [name, addrs] of Object.entries(os.networkInterfaces())) {
    for (const addr of addrs || []) {
      if (addr.internal || !addr.mac || addr.mac === '00:00:00:00:00:00' || seen.has(addr.mac)) continue;
      seen.add(addr.mac);
      set.add('device', `MAC address (${name})`, addr.mac, { mac: true });
    }
  }
}

function repoSlug(remoteUrl) {
  const m = /[/:]([\w.-]+\/[\w.-]+?)(?:\.git)?\/?$/.exec(remoteUrl.replace(/^[a-z+]+:\/\/[^/]*@/i, 'https://'));
  return m ? m[1] : null;
}

// Gather everything worth watching for. All sources are optional and any
// failure just means one fewer tripwire.
async function collectTripwires(options = {}) {
  const {
    cwd = process.cwd(),
    env = process.env,
    home = os.homedir(),
    watch = [],
    identity = true,
    device = true,
    secrets = true,
    files = true,
    platform = process.platform,
  } = options;

  const set = new WireSet();

  for (const value of watch) set.add('custom', `watched value "${value.length > 24 ? value.slice(0, 21) + '...' : value}"`, value);

  if (identity) {
    const [globalEmail, localEmail, globalName, localName, remote] = await Promise.all([
      run('git', ['config', '--global', 'user.email']),
      run('git', ['config', 'user.email'], { cwd }),
      run('git', ['config', '--global', 'user.name']),
      run('git', ['config', 'user.name'], { cwd }),
      run('git', ['config', '--get', 'remote.origin.url'], { cwd }),
    ]);

    for (const [value, label] of [
      [globalEmail, 'your git email'],
      [localEmail, 'your git email'],
      [env.GIT_AUTHOR_EMAIL, 'your git email'],
      [env.GIT_COMMITTER_EMAIL, 'your git email'],
      [env.EMAIL, 'your email ($EMAIL)'],
    ]) {
      if (value && /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(value.trim())) set.add('email', label, value);
    }

    let username = '';
    try {
      username = os.userInfo().username || '';
    } catch {
      username = env.USER || env.USERNAME || '';
    }

    const fullNames = [globalName, localName];
    if (platform === 'darwin') fullNames.push(await run('id', ['-F']));
    for (const name of fullNames) {
      if (!name) continue;
      const words = name.trim().split(/\s+/);
      if (name.toLowerCase() === username.toLowerCase()) continue;
      if (words.length >= 2 ? name.length >= 5 : name.length >= 6) set.add('name', 'your name', name);
    }

    if (username.length >= 4 && !GENERIC_USERNAMES.has(username.toLowerCase())) {
      set.add('username', 'your OS username', username);
    }

    if (home && home.length >= 6 && home !== '/' && home !== '/root') set.add('homedir', 'your home directory path', home);

    const hostnames = [[os.hostname(), 'your hostname']];
    if (platform === 'darwin') {
      const [computerName, localHostName] = await Promise.all([run('scutil', ['--get', 'ComputerName']), run('scutil', ['--get', 'LocalHostName'])]);
      hostnames.push([computerName, 'your computer name'], [localHostName, 'your hostname']);
    }
    for (const [raw, label] of hostnames) {
      if (!raw) continue;
      const host = raw.replace(/\.(local|lan|home|localdomain|internal)$/i, '');
      if (host.length >= 5 && !GENERIC_HOSTNAMES.has(host.toLowerCase())) set.add('hostname', label, host);
    }

    if (remote) {
      const slug = repoSlug(remote);
      if (slug && slug.length >= 8) set.add('project', `your repo (${slug})`, slug);
    }
  }

  if (device) {
    if (platform === 'darwin') {
      const ioreg = await run('ioreg', ['-rd1', '-c', 'IOPlatformExpertDevice']);
      const uuid = /"IOPlatformUUID"\s*=\s*"([^"]+)"/.exec(ioreg);
      const serial = /"IOPlatformSerialNumber"\s*=\s*"([^"]+)"/.exec(ioreg);
      if (uuid) set.add('device', 'hardware UUID', uuid[1]);
      if (serial && serial[1].length >= 8) set.add('device', 'serial number', serial[1]);
    } else if (platform === 'linux') {
      for (const file of ['/etc/machine-id', '/var/lib/dbus/machine-id']) {
        const id = readIfExists(file);
        if (id && id.trim().length >= 16) set.add('device', 'machine-id', id.trim());
      }
    }
    addMacAddresses(set);
  }

  if (secrets) {
    addSecretsFromPairs(set, Object.entries(env), 'env');
    if (files) collectFileSecrets(set, home, cwd);
  }

  return set.wires;
}

module.exports = {
  collectTripwires,
  buildPatterns,
  base64Fragments,
  parseDotenv,
  looksSecret,
  urlPassword,
  repoSlug,
  WireSet,
  SEVERITY,
};
