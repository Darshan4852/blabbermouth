'use strict';
// Keeps the last few runs on disk so a report can be shown again or exported
// later. What is stored is the summary plus one line per exchange: where it
// went, how big it was, what was found. Never header values, never bodies,
// and paths are masked before they get here.

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { describe } = require('./report');

const KEEP_RUNS = 20;

function homeDir(env = process.env) {
  return env.BLABBERMOUTH_HOME || path.join(os.homedir(), '.blabbermouth');
}

// The subset of a record that is safe and useful to keep.
function publicRecord(record) {
  return {
    id: record.id,
    t0: record.t0,
    dur: record.dur,
    protocol: record.protocol,
    httpVersion: record.httpVersion,
    method: record.method,
    host: record.host,
    port: record.port,
    path: record.path,
    status: record.status,
    reqBytes: record.reqBytes,
    resBytes: record.resBytes,
    reqContentType: record.reqContentType,
    resContentType: record.resContentType,
    category: record.category,
    client: record.client ? { pid: record.client.pid, name: record.client.name, chain: record.client.chain, root: record.client.root || undefined } : null,
    inspected: record.inspected,
    blocked: record.blocked || undefined,
    rejected: record.rejected || undefined,
    incomplete: record.incomplete || undefined,
    error: record.error,
    note: record.note,
    ids: record.ids && record.ids.length ? record.ids : undefined,
    findings: (record.findings || []).map((f) => ({
      label: f.label, kind: f.kind, class: f.class, severity: f.severity, encoding: f.encoding, where: f.where,
      detail: f.detail, count: f.count, redacted: f.redacted || undefined, verified: f.verified || undefined, belongs: f.belongs,
    })),
  };
}

function saveRun(summary, records, env = process.env) {
  const dir = path.join(homeDir(env), 'runs');
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const stamp = new Date(summary.startedAt || Date.now()).toISOString().replace(/[:.]/g, '-');
  const file = path.join(dir, `${stamp}.json`);
  fs.writeFileSync(file, JSON.stringify({ summary, records: records.map(publicRecord) }), { mode: 0o600 });
  const runs = fs.readdirSync(dir).filter((f) => f.endsWith('.json')).sort();
  for (const old of runs.slice(0, Math.max(0, runs.length - KEEP_RUNS))) fs.rmSync(path.join(dir, old), { force: true });
  return file;
}

// The ids of the saved runs, newest first. An id is the file's name without
// its extension, and the only ids ever acted on are ones found here, so no
// id from outside can point anywhere else.
function runIds(env = process.env) {
  try {
    return fs.readdirSync(path.join(homeDir(env), 'runs'), { withFileTypes: true })
      .filter((f) => f.isFile() && f.name.endsWith('.json'))
      .map((f) => f.name.slice(0, -'.json'.length))
      .sort()
      .reverse();
  } catch {
    return [];
  }
}

function runFile(id, env) {
  return path.join(homeDir(env), 'runs', `${id}.json`);
}

// The saved run with this id, or null. Throws if the file cannot be read.
function loadRun(id, env = process.env) {
  if (!runIds(env).includes(id)) return null;
  const run = JSON.parse(fs.readFileSync(runFile(id, env), 'utf8'));
  if (!run || !run.summary || !run.summary.totals) throw new Error('not a saved run');
  return { id, file: runFile(id, env), summary: describe(run.summary), records: run.records || [] };
}

// One line per saved run. A damaged file is listed too, so it can be deleted.
function listRuns(env = process.env) {
  return runIds(env).map((id) => {
    try {
      const { summary } = loadRun(id, env);
      return { id, command: summary.command || '', startedAt: summary.startedAt || null, verdict: summary.verdict, verdictWord: summary.verdictWord, quiet: summary.quiet, requests: summary.totals.requests };
    } catch {
      return { id, command: '', startedAt: null, verdict: null, verdictWord: null, quiet: false, requests: null };
    }
  });
}

// Deletes one saved run, or with 'all' every one. Returns how many went.
function deleteRuns(which, env = process.env) {
  const ids = runIds(env);
  const gone = which === 'all' ? ids : ids.filter((id) => id === which);
  for (const id of gone) fs.rmSync(runFile(id, env));
  return gone.length;
}

function loadLastRun(env = process.env) {
  const [id] = runIds(env);
  return id === undefined ? null : loadRun(id, env);
}

// Programs that would not accept the interception certificate for a host.
// Remembering them means a command fails because of us at most once.
function untrustingFile(env) {
  return path.join(homeDir(env), 'untrusting.json');
}

function loadUntrusting(env = process.env) {
  try {
    const data = JSON.parse(fs.readFileSync(untrustingFile(env), 'utf8'));
    return data && typeof data === 'object' ? data : {};
  } catch {
    return {};
  }
}

function rememberUntrusting(exe, host, env = process.env) {
  try {
    const data = loadUntrusting(env);
    const hosts = new Set(data[exe] || []);
    hosts.add(host);
    data[exe] = [...hosts].sort();
    fs.mkdirSync(homeDir(env), { recursive: true, mode: 0o700 });
    fs.writeFileSync(untrustingFile(env), JSON.stringify(data, null, 2), { mode: 0o600 });
  } catch {
    /* remembering is a convenience, never a requirement */
  }
}

function forgetUntrusting(env = process.env) {
  fs.rmSync(untrustingFile(env), { force: true });
}

module.exports = { saveRun, listRuns, loadRun, deleteRuns, loadLastRun, publicRecord, homeDir, loadUntrusting, rememberUntrusting, forgetUntrusting };
