'use strict';
// Turns the list of recorded exchanges into a summary, and the summary into
// the report printed when the command exits.

const { site, CATEGORY_LABEL } = require('./hosts');

const SEVERITY_RANK = { high: 0, medium: 1, low: 2 };
const KIND_RANK = { email: 0, name: 1, custom: 2, secret: 3, hostname: 4, device: 5, username: 6, homedir: 7, project: 8 };

function hostKey(record) {
  const defaultPort = record.protocol === 'http' || record.protocol === 'ws' ? 80 : 443;
  return record.port && record.port !== defaultPort ? `${record.host}:${record.port}` : record.host;
}

function place(finding) {
  let text;
  if (finding.where === 'header') text = `header ${finding.detail}`;
  else if (finding.where === 'url') text = finding.detail === 'path' ? 'URL path' : `URL ${finding.detail}`;
  else if (finding.where === 'ws') text = `WebSocket message${finding.detail ? ` ${finding.detail}` : ''}`;
  else text = finding.detail ? `body ${finding.detail}` : 'body';
  return finding.encoding && finding.encoding !== 'plain' ? `${text} (${finding.encoding})` : text;
}

// "curl ← zsh ← claude". Requests made by the watched command itself are not
// attributed: saying "by claude" on every line of a claude run is noise.
function clientName(client) {
  if (!client || client.root) return null;
  const chain = client.chain && client.chain.length ? client.chain : [client.name];
  return chain.slice(0, 3).join(' ← ');
}

const OTHER_HOSTS = '(other hosts)';

// Keeps the running totals for a session. Each finished exchange is added
// once and then no longer needed, so a session can run for days without the
// summary growing with the number of requests. The maps are capped as well:
// beyond the cap, further hosts are counted together.
class Aggregator {
  constructor({ maxHosts = 5000, maxDestinations = 200 } = {}) {
    this.maxHosts = maxHosts;
    this.maxDestinations = maxDestinations;
    this.hosts = new Map();
    this.leaks = new Map();
    this.prompts = new Map();
    this.credentials = new Map();
    this.notes = new Set();
    this.rejections = new Map();
    this.unreachable = new Map(); // host -> why blabbermouth could not reach it
    this.totals = { requests: 0, sent: 0, received: 0, opaque: 0, blocked: 0, redacted: 0, errors: 0, unreachable: 0 };
  }

  // The key to count a host under: its own, until there are too many.
  _slot(map, key, limit) {
    return map.has(key) || map.size < limit ? key : OTHER_HOSTS;
  }

  add(record) {
    const { hosts, leaks, prompts, credentials, notes, rejections, totals } = this;
    const name = hostKey(record);
    const key = this._slot(hosts, name, this.maxHosts);
    let host = hosts.get(key);
    if (!host) {
      host = {
        host: key, category: key === OTHER_HOSTS ? 'other' : record.category, requests: 0, sent: 0, received: 0, inspected: 0, opaque: 0,
        blocked: 0, errors: 0, clients: new Set(), ids: new Set(), reasons: new Set(), firstSeen: record.t0,
      };
      hosts.set(key, host);
    }
    host.requests++;
    host.sent += record.reqBytes || 0;
    host.received += record.resBytes || 0;
    if (record.inspected) host.inspected++;
    else {
      host.opaque++;
      if ((record.error || record.note) && host.reasons.size < 5) host.reasons.add(record.error || record.note);
    }
    if (record.blocked) host.blocked++;
    if (record.error && record.inspected && !record.blocked) host.errors++;
    if (record.rejected && rejections.size < 100) {
      const client = record.client ? record.client.name : null;
      rejections.set(`${client}|${name}`, { client, host: name });
    }
    const who = clientName(record.client);
    if (host.clients.size < 20) {
      if (who) host.clients.add(record.client.name);
      else if (record.client && !record.inspected) host.clients.add(record.client.name);
    }
    for (const id of record.ids || []) if (host.ids.size < 50) host.ids.add(id);

    totals.requests++;
    totals.sent += record.reqBytes || 0;
    totals.received += record.resBytes || 0;
    if (!record.inspected) totals.opaque++;
    if (record.blocked) totals.blocked++;
    if (record.error) totals.errors++;
    if (record.unreachable) {
      totals.unreachable++;
      const entry = this.unreachable.get(name);
      if (entry) entry.count++;
      else if (this.unreachable.size < 100) this.unreachable.set(name, { host: name, count: 1, reason: String(record.error || 'no answer') });
    }
    if (record.note && notes.size < 20 && /scan limit|could not be decoded|scan failed|without redaction/.test(record.note)) notes.add(`${name}: ${record.note}`);

    for (const finding of record.findings || []) {
      const stopped = !!finding.redacted || !!record.blocked;
      if (finding.redacted) totals.redacted++;

      if (finding.class === 'prompt') {
        let entry = prompts.get(finding.label);
        if (!entry) prompts.set(finding.label, (entry = { label: finding.label, kind: finding.kind, hosts: new Set(), count: 0, stopped: 0 }));
        if (entry.hosts.size < this.maxDestinations) entry.hosts.add(name);
        entry.count++;
        if (stopped) entry.stopped++;
        continue;
      }

      if (finding.class === 'credential') {
        let entry = credentials.get(finding.wire);
        if (!entry) credentials.set(finding.wire, (entry = { wire: finding.wire, label: finding.label, detected: finding.detected, hosts: new Map() }));
        const slot = this._slot(entry.hosts, name, this.maxDestinations);
        let via = entry.hosts.get(slot);
        if (!via) entry.hosts.set(slot, (via = { places: new Set(), verified: true }));
        if (via.places.size < 8) via.places.add(place(finding));
        if (!finding.verified) via.verified = false;
        continue;
      }

      let entry = leaks.get(finding.wire);
      if (!entry) {
        entry = { label: finding.label, kind: finding.kind, severity: finding.severity, destinations: new Map(), belongs: null };
        leaks.set(finding.wire, entry);
      }
      if (finding.belongs) entry.belongs = finding.belongs;
      const slot = this._slot(entry.destinations, name, this.maxDestinations);
      let destination = entry.destinations.get(slot);
      if (!destination) {
        destination = { host: slot, category: record.category, places: new Map(), count: 0, stopped: 0, redacted: 0, blocked: 0, clients: new Set() };
        entry.destinations.set(slot, destination);
      }
      const where = place(finding);
      if (destination.places.has(where) || destination.places.size < 12) destination.places.set(where, (destination.places.get(where) || 0) + 1);
      destination.count++;
      if (stopped) destination.stopped++;
      if (finding.redacted) destination.redacted++;
      else if (record.blocked) destination.blocked++;
      if (who && destination.clients.size < 8) destination.clients.add(who);
    }
  }

  result(info = {}) {
    const { hosts, leaks, prompts, credentials, notes, rejections, totals } = this;

    const leakList = [...leaks.values()]
      .map((entry) => {
        const destinations = [...entry.destinations.values()].map((d) => ({
          ...d,
          places: [...d.places.keys()],
          clients: [...d.clients],
          active: d.stopped < d.count,
        }));
        return { ...entry, destinations, active: destinations.some((d) => d.active) };
      })
      .sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] || (KIND_RANK[a.kind] ?? 9) - (KIND_RANK[b.kind] ?? 9) || a.label.localeCompare(b.label));

    const credentialList = [...credentials.values()].map((entry) => {
      const hostsUsed = [...entry.hosts.entries()].map(([host, via]) => ({ host, via: [...via.places], verified: via.verified }));
      const unverified = hostsUsed.filter((h) => !h.verified);
      const sites = new Set(unverified.map((h) => site(h.host.replace(/:\d+$/, ''))));
      return { label: entry.label, detected: !!entry.detected, hosts: hostsUsed, sites: sites.size, unverified: unverified.length, spread: sites.size > 1, leaked: leaks.has(entry.wire) };
    });

    const hostList = [...hosts.values()]
      .map((h) => ({ ...h, clients: [...h.clients], ids: [...h.ids].sort(), reasons: [...h.reasons] }))
      .sort((a, b) => b.sent - a.sent || b.requests - a.requests);

    const serious = leakList.filter((l) => l.active && l.severity === 'high');
    const moderate = leakList.filter((l) => l.active && l.severity === 'medium');
    const telemetry = hostList.filter((h) => h.category === 'telemetry');
    let verdict = 'tight-lipped';
    if (totals.requests === 0) verdict = 'silent';
    else if (serious.length) verdict = 'blabbermouth';
    else if (moderate.length || telemetry.length || credentialList.some((c) => c.spread)) verdict = 'chatty';
    else if (totals.opaque === totals.requests) verdict = 'unseen';

    const summary = {
      tool: 'blabbermouth',
      version: info.version,
      command: info.command || '',
      exitCode: info.exitCode ?? null,
      signal: info.signal || null,
      startedAt: info.startedAt || null,
      durationMs: info.durationMs ?? null,
      tripwires: info.tripwires ?? null,
      intercepting: info.intercepting !== false,
      verdict,
      totals: { ...totals, hosts: hostList.length },
      // How many of the requests are also listed one by one (the rest are in the totals only).
      detail: { kept: info.recordsKept ?? totals.requests, dropped: info.recordsDropped || 0 },
      internalErrors: info.internalErrors || 0,
      leaks: leakList,
      prompts: [...prompts.values()].map((p) => ({ ...p, hosts: [...p.hosts], redacted: p.stopped === p.count })),
      credentials: credentialList,
      telemetry: telemetry.map((h) => ({ host: h.host, requests: h.requests, sent: h.sent, ids: h.ids })),
      hosts: hostList,
      rejections: [...rejections.values()],
      unreachable: [...this.unreachable.values()],
      upstreamProxy: info.upstreamProxy || null,
      notes: [...notes],
    };
    return describe(summary);
  }
}

function summarize(records, info = {}) {
  const aggregator = new Aggregator();
  for (const record of records) aggregator.add(record);
  return aggregator.result(info);
}

// --- formatting ------------------------------------------------------------

function bytes(n) {
  if (n < 1000) return `${n} B`;
  if (n < 1e6) return `${(n / 1e3).toFixed(n < 1e4 ? 1 : 0)} kB`;
  if (n < 1e9) return `${(n / 1e6).toFixed(n < 1e7 ? 1 : 0)} MB`;
  return `${(n / 1e9).toFixed(1)} GB`;
}

function duration(ms) {
  if (ms === null || ms === undefined) return '';
  if (ms < 1000) return `${ms}ms`;
  if (ms < 60000) return `${(ms / 1000).toFixed(1)}s`;
  const minutes = Math.floor(ms / 60000);
  return `${minutes}m ${String(Math.round((ms % 60000) / 1000)).padStart(2, '0')}s`;
}

function plural(n, word, pluralWord) {
  return `${n} ${n === 1 ? word : pluralWord || `${word}s`}`;
}

function palette(enabled) {
  const wrap = (code) => (text) => (enabled ? `\x1b[${code}m${text}\x1b[0m` : String(text));
  return {
    bold: wrap('1'), dim: wrap('2'), red: wrap('31'), green: wrap('32'), yellow: wrap('33'), cyan: wrap('36'),
    redBold: wrap('1;31'), yellowBold: wrap('1;33'), greenBold: wrap('1;32'),
  };
}

function truncate(text, max) {
  text = String(text);
  return text.length <= max ? text : text.slice(0, Math.max(1, max - 1)) + '…';
}

const VERDICT_WORD = { silent: 'SILENT', unseen: 'UNSEEN', 'tight-lipped': 'TIGHT-LIPPED', chatty: 'CHATTY', blabbermouth: 'BLABBERMOUTH' };

function verdictLine(summary) {
  const word = VERDICT_WORD[summary.verdict];
  const t = summary.totals;
  if (summary.verdict === 'silent') return [word, 'no network traffic went through the proxy'];
  if (summary.verdict === 'unseen') {
    return [word, summary.intercepting ? `connected to ${plural(t.hosts, 'host')}, but nothing could be decrypted` : `connected to ${plural(t.hosts, 'host')} (decryption is off)`];
  }
  const stopped = stoppedCount(summary);
  const stoppedText = stopped ? [`${plural(stopped, 'leak')} stopped`] : [];
  if (summary.verdict === 'tight-lipped') {
    // The verdict overlooks what is in prompts, small details and whatever was
    // stopped. The sentence must not: it never says "nothing" when there was
    // something.
    const seen = plural(t.requests - t.opaque, 'request');
    const inPrompts = openPrompts(summary).map((p) => p.label);
    const small = summary.leaks.filter((l) => l.active);
    const smallHosts = new Set(small.flatMap((l) => l.destinations.filter((d) => d.active).map((d) => d.host)));
    const said = [];
    if (inPrompts.length) said.push(`${shortList(inPrompts)} ${inPrompts.length === 1 ? 'was' : 'were'} inside AI prompts`);
    if (small.length) said.push(`${shortList(small.map((l) => l.label))} went to ${plural(smallHosts.size, 'host')}`);
    if (said.length) said.push(`nothing else personal in ${seen}`);
    else said.push(stopped ? `nothing personal got out in ${seen}` : `nothing personal in ${seen}`);
    const unchecked = summary.credentials.filter((cred) => cred.unverified).length;
    if (unchecked) said.push(`${plural(unchecked, 'secret')} sent where the owner is unknown`);
    said.push(...stoppedText);
    if (t.opaque) said.push(`${plural(t.opaque, 'connection')} could not be inspected`);
    if (t.unreachable) said.push(`${plural(t.unreachable, 'request')} never reached ${t.unreachable === 1 ? 'its server' : 'their servers'}`);
    return [word, said.join('; ')];
  }
  const active = summary.leaks.filter((l) => l.active && l.severity !== 'low');
  const destinations = new Set(active.flatMap((l) => l.destinations.filter((d) => d.active).map((d) => d.host)));
  const parts = [];
  if (active.length) {
    // "your git email, your name, 3 secrets and 2 device identifiers went to 4 hosts"
    const named = active.filter((l) => l.kind !== 'secret' && l.kind !== 'device').map((l) => l.label);
    const secrets = active.filter((l) => l.kind === 'secret').length;
    const devices = active.filter((l) => l.kind === 'device').length;
    const things = named.slice(0, 3);
    if (named.length > 3) things.push(`${named.length - 3} more personal details`);
    if (secrets) things.push(plural(secrets, 'secret'));
    if (devices) things.push(plural(devices, 'device identifier'));
    parts.push(`${andList(things)} went to ${plural(destinations.size, 'host')}`);
  } else {
    const telemetry = summary.hosts.filter((h) => h.category === 'telemetry');
    const refused = telemetry.filter((h) => h.blocked >= h.requests).length;
    if (telemetry.length > refused) parts.push(`talked to ${plural(telemetry.length - refused, 'telemetry endpoint')}`);
    if (refused) parts.push(`${plural(refused, 'telemetry endpoint')} blocked`);
  }
  const spread = summary.credentials.filter((c) => c.spread);
  if (spread.length) parts.push(`${plural(spread.length, 'credential')} sent to more than one site`);
  if (!active.length) parts.push(...stoppedText);
  return [word, parts.join('; ')];
}

function andList(items) {
  return items.length > 1 ? `${items.slice(0, -1).join(', ')} and ${items[items.length - 1]}` : items[0];
}

function shortList(labels) {
  return andList(labels.length > 4 ? [...labels.slice(0, 3), `${labels.length - 3} more personal details`] : labels);
}

// Personal data that reached an LLM inside a prompt.
function openPrompts(summary) {
  return summary.prompts.filter((p) => !p.redacted);
}

// Things that were found and did not get out anywhere.
function stoppedCount(summary) {
  return summary.leaks.filter((l) => !l.active).length + summary.prompts.filter((p) => p.redacted).length;
}

// Everything was read, and nothing of the user's is known to have got out.
function nothingGotOut(summary) {
  return summary.verdict === 'silent' || (summary.verdict === 'tight-lipped' && !summary.totals.opaque && !openPrompts(summary).length &&
    !summary.leaks.some((l) => l.active) && !summary.credentials.some((c) => c.unverified));
}

// The verdict in words. Also applied to saved runs, so that an old one is
// described the way a new one would be.
function describe(summary) {
  [summary.verdictWord, summary.verdictDetail] = verdictLine(summary);
  summary.quiet = nothingGotOut(summary);
  return summary;
}

const MAX_ROWS = 10; // destinations listed per leak, hosts listed as not inspected
const MAX_HOST_ROWS = 25;

function renderTerminal(summary, { color = false, width = 100 } = {}) {
  const c = palette(color);
  const out = [];
  const line = (text = '') => out.push(text);
  const hostWidth = Math.min(38, Math.max(18, ...summary.hosts.map((h) => h.host.length))) + 2;

  const exit = summary.signal ? `killed by ${summary.signal}` : summary.exitCode === null ? '' : `exit ${summary.exitCode}`;
  const header = [truncate(summary.command, Math.max(20, width - 46)), exit, duration(summary.durationMs)].filter(Boolean).join(c.dim('  ·  '));
  line();
  line(`  ${c.bold('blabbermouth')}${c.dim('  ·  ')}${header}`);
  line();

  const [word, detail] = verdictLine(summary);
  const paint = { silent: c.greenBold, unseen: c.yellowBold, 'tight-lipped': c.greenBold, chatty: c.yellowBold, blabbermouth: c.redBold }[summary.verdict];
  line(`  ${paint(word)}${detail ? `  ${detail}` : ''}`);
  if (summary.totals.requests) {
    const t = summary.totals;
    const facts = [`${plural(t.requests, 'request')} to ${plural(t.hosts, 'host')}`, `↑ ${bytes(t.sent)} sent`, `↓ ${bytes(t.received)} received`];
    if (t.blocked) facts.push(c.yellow(`${t.blocked} blocked`));
    if (t.redacted) facts.push(c.green(`${t.redacted} redacted`));
    line(`  ${c.dim(facts.join('  ·  '))}`);
  }

  // Be loud when we were the reason something failed.
  // One warning per program, however many hosts it refused.
  const refused = new Map();
  for (const r of summary.rejections || []) {
    if (!refused.has(r.client || '')) refused.set(r.client || '', []);
    refused.get(r.client || '').push(r.host);
  }
  for (const [client, hosts] of refused) {
    const who = client || 'A program';
    const one = hosts.length === 1;
    const names = hosts.length > 4 ? `${hosts.slice(0, 3).join(', ')} and ${hosts.length - 3} more` : hosts.join(', ');
    line();
    line(`  ${c.yellowBold('!')} ${c.yellow(`${who} refused the interception certificate, so its ${one ? `connection to ${names}` : `connections to ${hosts.length} hosts (${names})`} failed.`)}`);
    line(`    ${c.dim(client ? `Run the command again: ${who} will now be watched from the outside for ${one ? 'that host' : 'those hosts'} (destination and size only).` : `Use --passthrough ${hosts.map((h) => h.replace(/:\d+$/, '')).join(',')} to leave ${one ? 'that host' : 'those hosts'} alone.`)}`);
  }

  // And when the network did not let us through.
  const unreachable = summary.unreachable || [];
  if (unreachable.length) {
    const count = unreachable.reduce((sum, u) => sum + u.count, 0);
    line();
    line(`  ${c.yellowBold('!')} ${c.yellow(`blabbermouth could not reach ${plural(unreachable.length, 'server')}, so ${count === 1 ? 'that request' : `${count} requests`} failed:`)}`);
    for (const u of unreachable.slice(0, MAX_ROWS)) line(`      ${truncate(u.host, hostWidth - 2).padEnd(hostWidth)}${c.dim(truncate(u.reason, Math.max(30, width - hostWidth - 8)))}`);
    if (unreachable.length > MAX_ROWS) line(c.dim(`      … and ${plural(unreachable.length - MAX_ROWS, 'more host')}`));
    const hint = unreachableHint(summary);
    if (hint) line(`    ${c.dim(hint)}`);
  }

  const leakSection = (title, list, paintLabel) => {
    if (!list.length) return;
    line();
    line(`  ${c.bold(title)}`);
    for (const leak of list) {
      line(`  ${paintLabel(leak.label)}${leak.belongs ? c.dim(`  belongs to ${leak.belongs}`) : ''}`);
      const shown = leak.destinations.slice(0, MAX_ROWS);
      for (const d of shown) {
        const status = d.redacted === d.count ? c.green('redacted before sending') : d.blocked === d.count ? c.green('blocked') : d.stopped ? c.yellow(`${d.stopped} of ${d.count} stopped`) : '';
        const where = truncate(d.places.join(', '), Math.max(24, width - hostWidth - 30));
        const times = d.count > 1 ? c.dim(` ×${d.count}`) : '';
        const by = d.clients.length ? c.dim(`  by ${truncate(d.clients[0], 30)}`) : '';
        line(`      → ${d.host.padEnd(hostWidth)}${where}${times}${by}${status ? `  ${status}` : ''}`);
      }
      if (leak.destinations.length > shown.length) line(c.dim(`      … and ${plural(leak.destinations.length - shown.length, 'more host')}`));
    }
  };

  leakSection('BLABBED', summary.leaks.filter((l) => l.severity === 'high'), (s) => c.red(s));
  leakSection('ALSO REVEALED', summary.leaks.filter((l) => l.severity === 'medium'), (s) => c.yellow(s));
  leakSection('MINOR', summary.leaks.filter((l) => l.severity === 'low'), (s) => c.dim(s));

  if (summary.prompts.length) {
    line();
    line(`  ${c.bold('IN PROMPTS')}  ${c.dim('personal data inside what was sent to an LLM API')}`);
    const groups = new Map();
    for (const p of summary.prompts) {
      const key = `${p.redacted ? 'r' : p.stopped ? 'p' : 's'}|${p.hosts.join(', ')}`;
      groups.set(key, [...(groups.get(key) || []), p]);
    }
    for (const [key, list] of groups) {
      const status = key[0] === 'r' ? `  ${c.green('redacted before sending')}` : key[0] === 'p' ? `  ${c.yellow('partly redacted')}` : '';
      line(`      ${list.map((p) => p.label).join(', ')} ${c.dim('→')} ${key.slice(2)}${status}`);
    }
  }

  if (summary.credentials.length) {
    line();
    line(`  ${c.bold('CREDENTIALS')}  ${c.dim(summary.credentials.some((cred) => cred.unverified) ? 'secrets sent the way credentials are sent' : 'secrets used the way secrets are meant to be used')}`);
    const labelWidth = Math.min(44, Math.max(...summary.credentials.map((cred) => cred.label.length))) + 2;
    for (const cred of summary.credentials.slice(0, 15)) {
      const hostsText = cred.hosts.map((h) => h.host).join(', ');
      const via = [...new Set(cred.hosts.flatMap((h) => h.via))].slice(0, 2).join(', ');
      const status = cred.leaked ? c.red('but also leaked, see above') : cred.spread ? c.yellow(`sent to ${cred.sites} different sites`) : cred.unverified ? c.yellow('owner unknown') : c.green('only there');
      line(`      ${truncate(cred.label, 44).padEnd(labelWidth)}${c.dim('→')} ${truncate(hostsText, 50)}  ${c.dim(via)}  ${status}`);
    }
    if (summary.credentials.length > 15) line(c.dim(`      … and ${plural(summary.credentials.length - 15, 'more credential')}`));
  }

  if (summary.hosts.length) {
    line();
    line(`  ${c.bold('HOSTS')}`);
    const listed = summary.hosts.slice(0, MAX_HOST_ROWS);
    for (const h of listed) {
      const label = h.inspected === 0 ? 'not inspected' : CATEGORY_LABEL[h.category] || '';
      const count = h.inspected === 0 ? plural(h.requests, 'conn') : plural(h.requests, 'req');
      const extras = [];
      if (h.ids.length) extras.push(`ids: ${truncate(h.ids.join(', '), 40)}`);
      if (h.blocked) extras.push(`${h.blocked} blocked`);
      if (h.errors) extras.push(`${h.errors} failed`);
      if (h.clients.length) extras.push(`by ${truncate(h.clients.join(', '), 28)}`);
      const paintHost = h.category === 'telemetry' ? c.yellow : (s) => s;
      line(
        `      ${paintHost(truncate(h.host, hostWidth - 2).padEnd(hostWidth))}${c.dim(label.padEnd(17))}${count.padStart(8)}  ↑ ${bytes(h.sent).padStart(7)}  ↓ ${bytes(h.received).padStart(7)}${extras.length ? c.dim(`   ${extras.join('  ·  ')}`) : ''}`,
      );
    }
    if (summary.hosts.length > listed.length) {
      const rest = summary.hosts.slice(listed.length);
      line(c.dim(`      … and ${plural(rest.length, 'more host')} (↑ ${bytes(rest.reduce((sum, h) => sum + h.sent, 0))} sent). Use --html or --json for all of them.`));
    }
  }

  const opaque = summary.hosts.filter((h) => h.opaque > 0);
  if (opaque.length && summary.intercepting) {
    line();
    line(`  ${c.bold('NOT INSPECTED')}  ${c.dim('only the destination and size are known')}`);
    for (const h of opaque.slice(0, MAX_ROWS)) line(`      ${h.host.padEnd(hostWidth)}${c.dim(truncate(h.reasons.join('; ') || 'tunnelled', Math.max(30, width - hostWidth - 8)))}`);
    if (opaque.length > MAX_ROWS) line(c.dim(`      … and ${plural(opaque.length - MAX_ROWS, 'more host')}`));
  }

  const notes = summary.notes.slice(0, 5);
  if (summary.detail && summary.detail.dropped) notes.push(`this was a long session: the totals cover all ${summary.totals.requests} requests, the request-by-request list only the last ${summary.detail.kept}`);
  if (summary.internalErrors) notes.push(`blabbermouth hit ${plural(summary.internalErrors, 'internal error')} and carried on; some requests may be missing from this report`);
  for (const note of notes) {
    if (out[out.length - 1] !== '') line();
    line(`  ${c.dim(`note: ${note}`)}`);
  }
  line();
  return out.join('\n');
}

const CERT_PROBLEM = /CERT|SELF_SIGNED|UNABLE_TO_VERIFY|UNABLE_TO_GET_ISSUER|ERR_TLS|HOSTNAME_MISMATCH/;
const NETWORK_PROBLEM = /^(ENOTFOUND|EAI_AGAIN|ECONNREFUSED|ETIMEDOUT|EHOSTUNREACH|ENETUNREACH|ECONNRESET)$/;

// What to try when servers could not be reached, if the reasons say.
function unreachableHint(summary) {
  const reasons = (summary.unreachable || []).map((u) => u.reason);
  if (reasons.some((r) => CERT_PROBLEM.test(r))) {
    return 'A server certificate was not trusted. If this network inspects TLS, set NODE_EXTRA_CA_CERTS or SSL_CERT_FILE to its CA before starting blabbermouth.';
  }
  if (!summary.upstreamProxy && reasons.some((r) => NETWORK_PROBLEM.test(r))) {
    return 'If this network only lets traffic out through a proxy, set HTTPS_PROXY or use --upstream-proxy <url>.';
  }
  return null;
}

// One line per finished exchange, for --live.
function renderLine(record, { color = false } = {}) {
  const c = palette(color);
  const status = record.blocked
    ? c.yellow('BLOCKED')
    : record.unreachable
      ? `${c.red('FAILED')} ${c.dim(truncate(String(record.error), 80))}`
      : record.error
        ? c.red(String(record.error).slice(0, 24))
        : String(record.status ?? '');
  const size = `↑${bytes(record.reqBytes || 0)} ↓${bytes(record.resBytes || 0)}`;
  const who = record.client ? c.dim(` [${record.client.name}]`) : '';
  const target = record.inspected ? `${record.method} ${hostKey(record)}${truncate(record.path || '', 60)}` : `TUNNEL ${hostKey(record)} ${c.dim('(not inspected)')}`;
  const flagged = (record.findings || []).filter((f) => f.class === 'leak');
  const flags = flagged.length ? `  ${c.red(`! ${[...new Set(flagged.map((f) => `${f.label} in ${place(f)}${f.redacted ? ' (redacted)' : ''}`))].slice(0, 3).join('; ')}`)}` : '';
  return `${c.dim('blabbermouth')} ${target}  ${status}  ${c.dim(size)}${who}${flags}`;
}

module.exports = { describe, Aggregator, summarize, renderTerminal, renderLine, bytes, duration, place, hostKey, clientName, verdictLine, plural };
