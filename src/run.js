'use strict';
// Runs a command with its network traffic routed through the proxy, then
// reports what it sent.

const { spawn } = require('node:child_process');
const { EphemeralCA } = require('./ca');
const { BlabProxy } = require('./proxy');
const { Scanner } = require('./scan');
const { collectTripwires } = require('./tripwires');
const { configuredHomes } = require('./homes');
const { ProcessResolver } = require('./procs');
const { trustedRoots, writeCaFiles, buildChildEnv } = require('./env');
const { upstreamFromEnv } = require('./upstream');
const { Aggregator, renderTerminal, renderLine, plural } = require('./report');
const { saveRun, publicRecord, loadUntrusting, rememberUntrusting } = require('./store');
const { version } = require('../package.json');

// Start the proxy and everything around it. Used by both `run` and `proxy`.
async function startSession(options = {}) {
  const env = options.env || process.env;
  const wires = await collectTripwires({
    cwd: options.cwd || process.cwd(),
    env,
    watch: options.watch || [],
    identity: options.identity !== false,
    device: options.device !== false,
    secrets: options.secrets !== false,
  });
  const scanner = new Scanner(wires, { homes: { configured: configuredHomes(env), trust: options.trust || [] } });
  const intercept = options.intercept !== false;
  const ca = intercept ? new EphemeralCA() : null;
  const roots = trustedRoots(env);
  const proxyOptions = options.proxyOptions || {};
  // The proxy this machine already goes through, if any: the command's own
  // proxy variables are about to point at us, so we take that one over.
  const upstream = upstreamFromEnv(env, options.upstreamProxy);

  const proxy = new BlabProxy({
    ca,
    scanner,
    intercept,
    h2: options.h2 !== false,
    insecure: !!options.insecure,
    upstreamCa: proxyOptions.extraUpstreamCa ? [...roots, ...proxyOptions.extraUpstreamCa] : roots,
    connectOverride: proxyOptions.connectOverride,
    upstream,
    passthrough: options.passthrough || [],
    keepBodies: options.keepBodies || 0,
    policy: { redact: !!options.redact, block: !!options.block, allow: options.allow || null, deny: options.deny || null },
  });
  // Totals are kept as requests finish, so they never depend on how many
  // requests are still held in memory.
  const aggregator = new Aggregator();
  const internal = { errors: 0 };
  proxy.on('record', (record) => {
    try {
      aggregator.add(record);
    } catch {
      internal.errors++;
    }
  });
  await proxy.listen(options.port || 0);
  // Pointed at ourselves (HTTPS_PROXY exported for `blabbermouth proxy` in
  // the same shell, say): that would be a loop, not a way out.
  if (upstream) {
    const self = (p) => p && p.port === proxy.port && /^(127\.0\.0\.1|localhost|::1)$/i.test(p.host);
    if (self(upstream.https)) upstream.https = null;
    if (self(upstream.http)) upstream.http = null;
  }
  const upstreamProxy = upstream && (upstream.https || upstream.http) ? (upstream.https || upstream.http).shown : null;

  const resolver = new ProcessResolver({ proxyPort: proxy.port, pathEnv: env.PATH });
  const untrusting = options.save === false ? {} : loadUntrusting(env);
  proxy.resolveClient = (port) => resolver.lookup(port);
  proxy.shouldBypassClient = (client, host) => {
    if (!client) return null;
    // Go programs on macOS verify through the system keychain and ignore the
    // CA variables, so decrypting would only break them. Watch from outside.
    if (process.platform === 'darwin' && client.go) return `${client.name} is a Go program, which on macOS ignores CA environment variables`;
    // A program that refused our certificate for this host on an earlier run.
    if (client.exe && untrusting[client.exe] && untrusting[client.exe].includes(host)) return `${client.name} does not accept the interception certificate for this host (remembered from an earlier run)`;
    return null;
  };
  proxy.on('rejected', ({ host, client, learned }) => {
    if (learned && client && client.exe && options.save !== false) rememberUntrusting(client.exe, host, env);
  });

  const files = intercept ? writeCaFiles(ca.caCertPem, { env, roots }) : null;
  const childEnv = buildChildEnv(env, {
    proxyUrl: proxy.url,
    caPath: files ? files.caPath : undefined,
    bundlePath: files ? files.bundlePath : undefined,
    intercept,
  });

  return {
    proxy,
    aggregator,
    internal,
    scanner,
    wires,
    resolver,
    files,
    childEnv,
    intercept,
    upstreamProxy,
    upstreamErrors: upstream ? upstream.errors : [],
    startedAt: Date.now(),
    async stop() {
      await proxy.close();
      if (files) files.cleanup();
    },
  };
}

function summarizeSession(session, info) {
  return session.aggregator.result({
    version,
    startedAt: new Date(session.startedAt).toISOString(),
    durationMs: Date.now() - session.startedAt,
    tripwires: session.wires.length,
    intercepting: session.intercept,
    recordsKept: session.proxy.records.length,
    recordsDropped: session.proxy.droppedRecords,
    internalErrors: (session.internal ? session.internal.errors : 0) + (session.proxy.internalErrors || 0),
    upstreamProxy: session.upstreamProxy || null,
    ...info,
  });
}

// While a command is being watched, its network goes through this process.
// If an unexpected error were allowed to end it, the command would lose its
// network halfway through and there would be no report. So for the length of
// a session such errors are counted, mentioned once, and survived; the report
// says how many there were.
function installSafetyNet(session, stderr) {
  const onError = (err) => {
    session.internal.errors++;
    if (session.internal.errors === 1) {
      const text = err && err.stack ? err.stack.split('\n').slice(0, 3).join('\n') : String(err);
      stderr.write(`blabbermouth: internal error (carrying on; please report it): ${text}\n`);
    }
  };
  process.on('uncaughtException', onError);
  process.on('unhandledRejection', onError);
  return () => {
    process.removeListener('uncaughtException', onError);
    process.removeListener('unhandledRejection', onError);
  };
}

// Give exchanges that are finishing a moment to finish, so the report is not
// missing the last response of a command that exited right after reading it.
async function settle(proxy, maxMs = 1500) {
  const deadline = Date.now() + maxMs;
  while (proxy._open.size && Date.now() < deadline) await new Promise((r) => setTimeout(r, 20));
}

async function runCommand(command, options = {}, io = {}) {
  const stderr = io.stderr || process.stderr;
  const color = options.color ?? (process.env.FORCE_COLOR ? process.env.FORCE_COLOR !== '0' : !!stderr.isTTY && !process.env.NO_COLOR);
  const say = (text) => {
    if (!options.quiet) stderr.write(`${text}\n`);
  };

  const session = await startSession(options);
  const { proxy } = session;
  const removeSafetyNet = installSafetyNet(session, stderr);
  // The command line is printed and saved, so it goes through the same
  // masking as everything else that is kept.
  const display = options.display || session.scanner.maskCommand(command);

  if (options.live) proxy.on('record', (record) => {
    try {
      stderr.write(`${renderLine(record, { color })}\n`);
    } catch {
      session.internal.errors++;
    }
  });
  if (options.onSession) await options.onSession(session);

  for (const problem of session.upstreamErrors) say(`blabbermouth: not using the proxy in the environment: ${problem}; connecting directly`);
  const mode = [
    options.redact && 'redacting',
    options.block && 'blocking leaks',
    !session.intercept && 'not decrypting',
    session.upstreamProxy && `out through ${session.upstreamProxy}`,
  ].filter(Boolean).join(', ');
  say(`${color ? '\x1b[2m' : ''}blabbermouth: watching ${display} (${plural(session.wires.length, 'tripwire')} armed${mode ? `; ${mode}` : ''})${color ? '\x1b[0m' : ''}`);

  const result = await new Promise((resolve) => {
    let child;
    try {
      child = spawn(command[0], command.slice(1), { stdio: 'inherit', env: session.childEnv, shell: process.platform === 'win32' });
    } catch (err) {
      return resolve({ error: err });
    }
    session.resolver.rootPid = child.pid;
    // Ctrl-C reaches the child directly (same terminal). We only need to stay
    // alive long enough to report; signals sent to us alone are passed on.
    const forward = (signal) => () => {
      if (!child.killed && !(signal === 'SIGINT' && process.stdin.isTTY)) child.kill(signal);
    };
    const handlers = { SIGINT: forward('SIGINT'), SIGTERM: forward('SIGTERM'), SIGHUP: forward('SIGHUP') };
    for (const [signal, handler] of Object.entries(handlers)) process.on(signal, handler);
    const done = (outcome) => {
      for (const [signal, handler] of Object.entries(handlers)) process.removeListener(signal, handler);
      resolve(outcome);
    };
    child.once('error', (error) => done({ error }));
    child.once('exit', (code, signal) => done({ code, signal }));
  });

  if (result.error) {
    removeSafetyNet();
    await session.stop();
    const missing = result.error.code === 'ENOENT';
    stderr.write(`blabbermouth: ${missing ? `command not found: ${command[0]}` : `could not start ${command[0]}: ${result.error.message}`}\n`);
    return { exitCode: missing ? 127 : 126, summary: null, records: [] };
  }

  await settle(proxy);
  proxy.flush();
  const summary = summarizeSession(session, { command: display, exitCode: result.code, signal: result.signal });
  const records = proxy.records.map(publicRecord);

  if (!options.quiet) stderr.write(`${renderTerminal(summary, { color, width: stderr.columns || 100 })}\n`);
  if (options.save !== false) {
    try {
      saveRun(summary, proxy.records);
    } catch {
      /* a read-only home directory should not fail the run */
    }
  }
  if (options.onFinish) await options.onFinish(summary, records, session);
  await session.stop();
  removeSafetyNet();

  let exitCode = result.code ?? (result.signal ? 128 + (require('node:os').constants.signals[result.signal] || 0) : 1);
  if (options.failOnLeak && summary.leaks.some((l) => l.active && l.severity !== 'low')) exitCode = exitCode || 3;
  return { exitCode, summary, records };
}

module.exports = { runCommand, startSession, summarizeSession, settle, installSafetyNet };
