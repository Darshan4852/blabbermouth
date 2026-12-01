'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { startUi } = require('../src/ui');
const { renderPage } = require('../src/page');
const { client } = require('../src/page-client');
const { saveRun, listRuns, loadRun, deleteRuns } = require('../src/store');
const { summarize } = require('../src/report');
const { exec } = require('./helpers');

const BIN = path.join(__dirname, '..', 'bin', 'blabbermouth.js');

function homeWith(count) {
  const env = { BLABBERMOUTH_HOME: fs.mkdtempSync(path.join(os.tmpdir(), 'blab-ui-')) };
  for (let i = 0; i < count; i++) {
    saveRun(summarize([], { command: `run ${i}`, startedAt: new Date(Date.UTC(2026, 0, 1 + i)).toISOString(), version: 'x' }), [], env);
  }
  return env;
}

function request(url, { method = 'GET', headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request(url, { method, headers }, (res) => {
      let text = '';
      res.on('data', (c) => (text += c));
      res.on('end', () => resolve({ status: res.statusCode, text, headers: res.headers }));
    });
    req.on('error', reject);
    req.end(body);
  });
}
const del = (ui, id, headers = {}) => request(`${ui.url}delete`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-blabbermouth': 'delete', ...headers }, body: JSON.stringify({ id }) });

test('saved runs: listed newest first, read, and deleted one by one or all', () => {
  const env = homeWith(3);
  const runs = listRuns(env);
  assert.deepEqual(runs.map((r) => r.command), ['run 2', 'run 1', 'run 0']);
  assert.equal(loadRun(runs[1].id, env).summary.command, 'run 1');
  assert.equal(deleteRuns(runs[1].id, env), 1);
  assert.equal(deleteRuns(runs[1].id, env), 0, 'already gone');
  assert.deepEqual(listRuns(env).map((r) => r.command), ['run 2', 'run 0']);
  fs.writeFileSync(path.join(env.BLABBERMOUTH_HOME, 'runs', '2020-01-01.json'), '{bad');
  assert.equal(listRuns(env)[2].requests, null, 'a damaged file is listed, so that it can be deleted');
  assert.equal(deleteRuns('all', env), 3);
  assert.deepEqual(listRuns(env), []);
});

test('a run saved by an older version is described as a new one would be', () => {
  const env = { BLABBERMOUTH_HOME: fs.mkdtempSync(path.join(os.tmpdir(), 'blab-ui-')) };
  const summary = summarize([{
    id: 1, t0: 1, protocol: 'https', host: 'api.llm.example', port: 443, category: 'llm', inspected: true, reqBytes: 1, resBytes: 1,
    findings: [{ wire: 'w1', label: 'your git email', kind: 'email', class: 'prompt', severity: 'high', where: 'body', detail: '$.a', encoding: 'plain', count: 1 }],
  }], { startedAt: '2026-01-01T00:00:00.000Z' });
  saveRun({ ...summary, verdictDetail: 'nothing personal in 1 request', quiet: undefined }, [], env);
  const [run] = listRuns(env);
  assert.equal(run.quiet, false);
  assert.match(loadRun(run.id, env).summary.verdictDetail, /^your git email was inside AI prompts/);
});

test('no id reaches outside the folder of saved runs', () => {
  const env = homeWith(1);
  const outside = path.join(env.BLABBERMOUTH_HOME, 'keep.json');
  fs.writeFileSync(outside, '{}');
  fs.symlinkSync(outside, path.join(env.BLABBERMOUTH_HOME, 'runs', 'link.json'));
  for (const id of ['../keep', '..%2fkeep', outside.replace(/\.json$/, ''), '', '.', 'link', 'ALL', null, undefined]) {
    assert.equal(deleteRuns(id, env), 0, String(id));
    assert.equal(loadRun(id, env), null, String(id));
  }
  assert.ok(fs.existsSync(outside));
  assert.equal(listRuns(env).length, 1);
});

test('the dashboard lists, opens and deletes saved runs', async () => {
  const env = homeWith(3);
  const ui = await startUi(null, { env });
  try {
    const page = await request(ui.url);
    assert.equal(page.status, 200);
    assert.match(page.headers['content-security-policy'], /default-src 'none'/);
    const runs = JSON.parse((await request(`${ui.url}runs`)).text);
    assert.equal(runs.length, 3);
    assert.equal(JSON.parse((await request(`${ui.url}run?id=${runs[0].id}`)).text).summary.command, 'run 2');
    assert.equal((await request(`${ui.url}run?id=nope`)).status, 404);
    assert.equal((await request(`${ui.url}events`)).status, 404, 'nothing is live');
    assert.deepEqual(JSON.parse((await del(ui, runs[0].id)).text), { deleted: 1 });
    assert.equal((await del(ui, runs[0].id)).status, 404);
    assert.equal((await del(ui, 5)).status, 404);
    assert.deepEqual(JSON.parse((await del(ui, 'all')).text), { deleted: 2 });
    assert.deepEqual(listRuns(env), []);
  } finally {
    await ui.close();
  }
});

test('another site cannot delete anything through the browser', async () => {
  const env = homeWith(2);
  const ui = await startUi(null, { env });
  try {
    const [{ id }] = listRuns(env);
    const port = new URL(ui.url).port;
    const refused = [
      await request(`${ui.url}delete?id=${id}`),
      await request(`${ui.url}delete`, { method: 'POST', headers: { 'content-type': 'text/plain' }, body: JSON.stringify({ id }) }),
      await del(ui, id, { origin: 'https://evil.test' }),
      await del(ui, id, { origin: 'null' }),
      await request(`${ui.url}delete`, { method: 'OPTIONS', headers: { origin: 'https://evil.test' } }),
    ];
    assert.deepEqual(refused.map((r) => r.status), [403, 403, 403, 403, 403]);
    assert.ok(refused.every((r) => !r.headers['access-control-allow-origin']));
    assert.equal((await del(ui, id, { host: `evil.test:${port}` })).status, 404);
    assert.equal((await request(`http://127.0.0.1:${port}/runs`)).status, 404, 'the random path is needed');
    assert.equal((await request(`${ui.url}delete`, { method: 'POST', headers: { 'x-blabbermouth': 'delete' }, body: 'x' })).status, 400);
    assert.equal(listRuns(env).length, 2);
    assert.equal((await del(ui, id, { origin: new URL(ui.url).origin })).status, 200, 'its own page can');
  } finally {
    await ui.close();
  }
});

test('the page: every page in the menu exists, and nothing is written as markup', () => {
  const source = client.toString();
  const ids = [...source.slice(source.indexOf('const PAGES')).split(';')[0].matchAll(/\['(\w+)', '/g)].map((m) => m[1]);
  assert.deepEqual(ids, ['overview', 'data', 'servers', 'fix', 'messages', 'runs']);
  const page = renderPage({ summary: null, server: true });
  for (const id of ids) assert.ok(page.includes(`id="page-${id}"`), id);
  // The browser would scroll to an element with the name of a page.
  for (const id of ids.filter((x) => x !== 'data')) assert.ok(!page.includes(`id="${id}"`), id);
  for (const id of new Set([...source.matchAll(/\$\('([\w-]+)'\)/g)].map((m) => m[1]))) assert.ok(page.includes(`id="${id}"`), `#${id} is used and is there`);
  assert.ok(!/innerHTML|outerHTML|insertAdjacentHTML|document\.write/.test(source));
});

test('the page: a report cannot list or delete, and its data cannot break out', () => {
  const summary = summarize([], { command: '</script><b>&', version: 'x' });
  const page = renderPage({ summary });
  assert.match(page, /"server":false/);
  assert.ok(!page.includes('</script><b>'));
  assert.match(renderPage({ summary: null, server: true }), /<title>saved runs/);
});

test('`runs` and `delete`: asks first, and never takes a command for an order', async () => {
  const env = homeWith(2);
  const blab = (...args) => exec(process.execPath, [BIN, ...args], { env });
  assert.match((await blab('runs')).stdout, / 1 .*run 1\n +2 .*run 0\n/);
  const unasked = await blab('delete', '1');
  assert.match(unasked.stderr, /not deleted/);
  assert.equal(listRuns(env).length, 2);
  assert.match((await blab('--yes', 'delete', '9')).stderr, /no saved run 9/);
  assert.match((await blab('--yes', 'delete', '1')).stdout, /Deleted 1 saved run\./);
  assert.deepEqual(listRuns(env).map((r) => r.command), ['run 0']);
  await blab('--yes', '--no-save', '--quiet', '--', 'delete', 'all');
  assert.equal(listRuns(env).length, 1, 'after "--" it is a command to watch');
  assert.match((await blab('--yes', 'delete', 'all')).stdout, /Deleted 1 saved run\./);
  assert.match((await blab('runs')).stdout, /No saved runs/);
});
