'use strict';
// The live dashboard: a page on 127.0.0.1 that updates as requests go by.
//
// It is reachable only from this machine, only under a random path, and only
// when asked for by its literal address, so another site open in the browser
// cannot find it or read it. Deleting a saved run also takes a header that a
// page on another site cannot send.
//
// Without a session it only shows the runs saved on this computer.

const crypto = require('node:crypto');
const http = require('node:http');
const { spawn } = require('node:child_process');
const { renderPage } = require('./page');
const { publicRecord, listRuns, loadRun, deleteRuns } = require('./store');
const { version } = require('../package.json');

async function startUi(session, { command = '', port = 0, env = process.env } = {}) {
  const token = crypto.randomBytes(12).toString('hex');
  const clients = new Set();
  const dirty = new Set();
  let finalSummary = null;
  let timer = null;

  const currentSummary = () =>
    finalSummary ||
    (session && session.aggregator.result({
      version,
      command,
      startedAt: new Date(session.startedAt).toISOString(),
      durationMs: Date.now() - session.startedAt,
      tripwires: session.wires.length,
      intercepting: session.intercept,
      recordsKept: session.proxy.records.length,
      recordsDropped: session.proxy.droppedRecords,
      internalErrors: (session.internal ? session.internal.errors : 0) + (session.proxy.internalErrors || 0),
    })) ||
    null;
  const currentRecords = () => (session ? session.proxy.records.map(publicRecord) : []);

  const push = () => {
    timer = null;
    if (!clients.size) return dirty.clear();
    const payload = JSON.stringify({ summary: currentSummary(), running: !finalSummary, records: [...dirty].map(publicRecord) });
    dirty.clear();
    for (const res of clients) res.write(`event: update\ndata: ${payload}\n\n`);
  };
  const schedule = (record) => {
    if (record) dirty.add(record);
    if (!timer) timer = setTimeout(push, 150);
  };
  if (session) {
    session.proxy.on('start', schedule);
    session.proxy.on('record', schedule);
  }

  const json = (res, status, value) => {
    res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' });
    res.end(JSON.stringify(value));
  };
  const refuse = (res, status, text) => {
    res.writeHead(status, { 'content-type': 'text/plain', 'cache-control': 'no-store' });
    res.end(`${text}\n`);
  };

  function deleteRoute(req, res) {
    const sameOrigin = !req.headers.origin || req.headers.origin === `http://${req.headers.host}`;
    if (req.method !== 'POST' || req.headers['x-blabbermouth'] !== 'delete' || !sameOrigin) return refuse(res, 403, 'refused');
    let text = '';
    req.setEncoding('utf8');
    req.on('data', (chunk) => {
      text += chunk;
      if (text.length > 1000) req.destroy();
    });
    req.on('end', () => {
      try {
        const { id } = JSON.parse(text);
        const deleted = typeof id === 'string' ? deleteRuns(id, env) : 0;
        if (!deleted && id !== 'all') return refuse(res, 404, 'there is no such saved run');
        return json(res, 200, { deleted });
      } catch (err) {
        return refuse(res, err instanceof SyntaxError ? 400 : 500, err instanceof SyntaxError ? 'bad request' : `the file could not be deleted: ${err.code || err.message}`);
      }
    });
    return undefined;
  }

  const server = http.createServer((req, res) => {
    const expectedHosts = [`127.0.0.1:${server.address().port}`, `localhost:${server.address().port}`];
    if (!expectedHosts.includes(req.headers.host) || !req.url.startsWith(`/${token}/`)) {
      res.writeHead(404, { 'content-type': 'text/plain' });
      return res.end('not found\n');
    }
    const route = req.url.slice(token.length + 2).split('?')[0];
    if (route === '') {
      res.writeHead(200, {
        'content-type': 'text/html; charset=utf-8',
        'cache-control': 'no-store',
        'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'",
        'x-content-type-options': 'nosniff',
        'referrer-policy': 'no-referrer',
      });
      return res.end(renderPage({ summary: currentSummary(), records: currentRecords(), live: !!session, server: true, version }));
    }
    if (route === 'runs') return json(res, 200, listRuns(env));
    if (route === 'run') {
      try {
        const run = loadRun(new URL(req.url, 'http://localhost').searchParams.get('id'), env);
        return run ? json(res, 200, { summary: run.summary, records: run.records }) : refuse(res, 404, 'there is no such saved run');
      } catch {
        return refuse(res, 500, 'the file is damaged');
      }
    }
    if (route === 'delete') return deleteRoute(req, res);
    if (route === 'events' && session) {
      res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-store', connection: 'keep-alive' });
      res.write(`event: update\ndata: ${JSON.stringify({ summary: currentSummary(), running: !finalSummary, records: currentRecords() })}\n\n`);
      clients.add(res);
      req.on('close', () => clients.delete(res));
      return undefined;
    }
    res.writeHead(404, { 'content-type': 'text/plain' });
    return res.end('not found\n');
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, '127.0.0.1', resolve);
  });
  const url = `http://127.0.0.1:${server.address().port}/${token}/`;

  return {
    url,
    open() {
      const opener = process.platform === 'darwin' ? 'open' : process.platform === 'win32' ? 'cmd' : 'xdg-open';
      const args = process.platform === 'win32' ? ['/c', 'start', '', url] : [url];
      try {
        const child = spawn(opener, args, { stdio: 'ignore', detached: true });
        child.on('error', () => {});
        child.unref();
      } catch {
        /* no browser to open; the URL was printed */
      }
    },
    finish(summary) {
      finalSummary = summary;
      schedule();
    },
    untilClosed() {
      return new Promise((resolve) => {
        const stop = () => {
          process.removeListener('SIGINT', stop);
          process.removeListener('SIGTERM', stop);
          this.close().then(resolve);
        };
        process.on('SIGINT', stop);
        process.on('SIGTERM', stop);
      });
    },
    close() {
      clearTimeout(timer);
      for (const res of clients) res.end();
      if (server.closeAllConnections) server.closeAllConnections();
      return new Promise((resolve) => server.close(() => resolve()));
    },
  };
}

module.exports = { startUi };
