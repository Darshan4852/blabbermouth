'use strict';
// The proxy blabbermouth itself has to go through to reach the internet.
//
// On a corporate network, in CI, or in a sandbox, the only way out is often
// an HTTP proxy named in HTTPS_PROXY. The watched command's own HTTPS_PROXY
// is pointed at blabbermouth, so blabbermouth has to take over the original
// one: read it from the environment it was started with, honour NO_PROXY the
// way curl does, and open its connections to real servers through it with
// CONNECT.

const net = require('node:net');

// Only plain-HTTP proxies are spoken to. (An https:// proxy URL is accepted
// as well, the way curl's HTTPS_PROXY usually is in practice: most of them
// are HTTP proxies named with the wrong scheme.)
function parseProxyUrl(value) {
  if (!value) return null;
  let text = String(value).trim();
  if (!text) return null;
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) text = `http://${text}`;
  let url;
  try {
    url = new URL(text);
  } catch {
    return { error: `not a URL: ${value}` };
  }
  const scheme = url.protocol.replace(/:$/, '').toLowerCase();
  if (scheme !== 'http' && scheme !== 'https') return { error: `${scheme}:// proxies are not supported (only http://)`, url: text };
  const host = url.hostname.replace(/^\[|\]$/g, '');
  if (!host) return { error: `no host in ${value}` };
  const port = url.port ? Number(url.port) : scheme === 'https' ? 443 : 80;
  let auth = null;
  if (url.username || url.password) {
    const user = decodeURIComponent(url.username);
    const pass = decodeURIComponent(url.password);
    auth = `Basic ${Buffer.from(`${user}:${pass}`).toString('base64')}`;
  }
  // The address as it may be printed: never with the password.
  const shown = `http://${net.isIPv6(host) ? `[${host}]` : host}:${port}`;
  return { host, port, auth, shown };
}

function ipv4ToInt(ip) {
  return ip.split('.').reduce((n, part) => (n << 8) + Number(part), 0) >>> 0;
}

// NO_PROXY as curl reads it: comma- or space-separated; "*" means every host;
// "example.com", ".example.com" and "*.example.com" all cover the domain and
// everything under it; an IPv4 address may carry a /prefix; any entry may
// carry a :port.
function parseNoProxy(value) {
  const rules = [];
  for (const raw of String(value || '').split(/[\s,]+/)) {
    let entry = raw.trim().toLowerCase();
    if (!entry) continue;
    if (entry === '*') {
      rules.push({ all: true });
      continue;
    }
    let port = null;
    const bracket = /^\[([^\]]+)\](?::(\d+))?$/.exec(entry);
    if (bracket) {
      entry = bracket[1];
      port = bracket[2] ? Number(bracket[2]) : null;
    } else if ((entry.match(/:/g) || []).length === 1) {
      const [h, p] = entry.split(':');
      entry = h;
      port = /^\d+$/.test(p) ? Number(p) : null;
    }
    const cidr = /^(\d+\.\d+\.\d+\.\d+)\/(\d{1,2})$/.exec(entry);
    if (cidr && net.isIPv4(cidr[1])) {
      const bits = Math.min(32, Number(cidr[2]));
      const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
      rules.push({ net: (ipv4ToInt(cidr[1]) & mask) >>> 0, mask, port });
      continue;
    }
    if (net.isIP(entry)) {
      rules.push({ ip: entry, port });
      continue;
    }
    rules.push({ domain: entry.replace(/^\*?\./, ''), port });
  }
  return rules;
}

function bypasses(rules, host, port) {
  const h = String(host).toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  for (const rule of rules) {
    if (rule.all) return true;
    if (rule.port && rule.port !== port) continue;
    if (rule.mask !== undefined) {
      if (net.isIPv4(h) && ((ipv4ToInt(h) & rule.mask) >>> 0) === rule.net) return true;
    } else if (rule.ip) {
      if (h === rule.ip) return true;
    } else if (h === rule.domain || h.endsWith(`.${rule.domain}`)) {
      return true;
    }
  }
  return false;
}

const LOOPBACK = (host) => /^(localhost|127\.\d+\.\d+\.\d+|::1|0\.0\.0\.0)$/i.test(String(host).replace(/^\[|\]$/g, ''));

// The upstream proxy settings found in an environment, or null when there
// are none. `override` is the --upstream-proxy flag: a URL, or false for
// "connect directly".
function upstreamFromEnv(env = process.env, override) {
  if (override === false) return null;
  const pick = (...names) => {
    for (const name of names) if (env[name] && String(env[name]).trim()) return env[name];
    return null;
  };
  const httpsValue = override || pick('HTTPS_PROXY', 'https_proxy', 'ALL_PROXY', 'all_proxy');
  const httpValue = override || pick('HTTP_PROXY', 'http_proxy', 'ALL_PROXY', 'all_proxy');
  if (!httpsValue && !httpValue) return null;
  const https = parseProxyUrl(httpsValue);
  const http = parseProxyUrl(httpValue);
  const errors = [https, http].filter((p) => p && p.error).map((p) => p.error);
  const usable = (p) => (p && !p.error ? p : null);
  return {
    https: usable(https),
    http: usable(http),
    noProxy: override ? [] : parseNoProxy(pick('NO_PROXY', 'no_proxy')),
    errors: [...new Set(errors)],
  };
}

// Which proxy, if any, a connection to host:port should go through.
// `scheme` is the scheme of what will be sent over it: 'https' for anything
// encrypted or tunnelled, 'http' for plain HTTP.
function proxyFor(upstream, host, port, scheme = 'https') {
  if (!upstream) return null;
  if (LOOPBACK(host)) return null;
  const proxy = scheme === 'http' ? upstream.http || upstream.https : upstream.https || upstream.http;
  if (!proxy) return null;
  if (bypasses(upstream.noProxy, host, port)) return null;
  return proxy;
}

const CONNECT_TIMEOUT_MS = 30000;
const MAX_RESPONSE_HEAD = 16 * 1024;

// Opens a tunnel to host:port through an HTTP proxy. Calls back with a plain
// socket that is connected to host:port, or with an error that says what the
// proxy answered.
function connectThrough(proxy, host, port, callback) {
  const socket = net.connect(proxy.port, proxy.host);
  let done = false;
  let head = Buffer.alloc(0);
  const finish = (err) => {
    if (done) return;
    done = true;
    clearTimeout(timer);
    socket.removeListener('data', onData);
    socket.removeListener('error', onError);
    socket.removeListener('close', onClose);
    if (err) {
      socket.destroy();
      callback(err);
    } else {
      callback(null, socket);
    }
  };
  const fail = (message, code) => {
    const err = new Error(message);
    err.code = code;
    err.blabMessage = true; // the report shows the sentence, not the code
    return err;
  };
  const onError = (err) => {
    const wrapped = fail(`could not reach the upstream proxy ${proxy.shown}: ${err.code || err.message}`, 'UPSTREAM_PROXY_UNREACHABLE');
    finish(wrapped);
  };
  const onClose = () => finish(fail(`the upstream proxy ${proxy.shown} closed the connection`, 'UPSTREAM_PROXY_CLOSED'));
  const onData = (chunk) => {
    head = Buffer.concat([head, chunk]);
    const end = head.indexOf('\r\n\r\n');
    if (end === -1) {
      if (head.length > MAX_RESPONSE_HEAD) finish(fail(`the upstream proxy ${proxy.shown} sent a response that is too long`, 'UPSTREAM_PROXY_BAD_RESPONSE'));
      return;
    }
    const statusLine = head.subarray(0, head.indexOf('\r\n')).toString('latin1');
    const m = /^HTTP\/1\.[01] (\d{3})(?: (.*))?$/.exec(statusLine);
    if (!m) return finish(fail(`the upstream proxy ${proxy.shown} did not answer in HTTP`, 'UPSTREAM_PROXY_BAD_RESPONSE'));
    const status = Number(m[1]);
    if (status < 200 || status > 299) {
      const why = status === 407 ? 'wants a user name and password (put them in the proxy URL)' : `answered ${status}${m[2] ? ` ${m[2]}` : ''}`;
      return finish(fail(`the upstream proxy ${proxy.shown} ${why}`, `UPSTREAM_PROXY_${status}`));
    }
    const rest = head.subarray(end + 4);
    socket.pause();
    if (rest.length) socket.unshift(rest);
    return finish(null);
  };
  const timer = setTimeout(() => finish(fail(`the upstream proxy ${proxy.shown} did not answer`, 'UPSTREAM_PROXY_TIMEOUT')), CONNECT_TIMEOUT_MS);
  timer.unref();
  socket.on('error', onError);
  socket.on('close', onClose);
  socket.on('data', onData);
  socket.once('connect', () => {
    const authority = net.isIPv6(host) ? `[${host}]:${port}` : `${host}:${port}`;
    let request = `CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n`;
    if (proxy.auth) request += `Proxy-Authorization: ${proxy.auth}\r\n`;
    socket.write(`${request}\r\n`);
  });
  return socket;
}

module.exports = { parseProxyUrl, parseNoProxy, bypasses, upstreamFromEnv, proxyFor, connectThrough };
