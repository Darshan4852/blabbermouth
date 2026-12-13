'use strict';
// `blabbermouth proxy`: run only the proxy, for programs you start yourself
// (an editor, a long-lived shell, something launched by another tool).

const fs = require('node:fs');
const path = require('node:path');
const { startSession, summarizeSession, settle, installSafetyNet } = require('./run');
const { renderTerminal, renderLine, plural } = require('./report');
const { saveRun, publicRecord } = require('./store');

const quote = (value) => `'${String(value).replace(/'/g, `'\\''`)}'`;

async function serveProxy(settings, options, { stdout, stderr, writeOutputs }) {
  const session = await startSession(settings);
  const { proxy } = session;
  const removeSafetyNet = installSafetyNet(session, stderr);
  const color = !!stderr.isTTY && !process.env.NO_COLOR && settings.color !== false;

  // Everything the wrapper would have set, as a file to source.
  const exportsText = Object.entries(session.childEnv)
    .filter(([name, value]) => process.env[name] !== value)
    .map(([name, value]) => `export ${name}=${quote(value)}`)
    .join('\n');
  let envFile = null;
  if (session.files) {
    envFile = path.join(session.files.dir, 'env.sh');
    fs.writeFileSync(envFile, `${exportsText}\n`, { mode: 0o600 });
  }

  let ui = null;
  if (options.ui) {
    ui = await require('./ui').startUi(session, { command: 'blabbermouth proxy' });
    if (!process.env.BLABBERMOUTH_NO_OPEN) ui.open();
  }

  stderr.write(
    [
      '',
      `  blabbermouth proxy is listening on ${proxy.url}  (${plural(session.wires.length, 'tripwire')} armed)`,
      session.upstreamProxy ? `  It reaches the internet through ${session.upstreamProxy}.` : null,
      ...session.upstreamErrors.map((problem) => `  Not using the proxy in the environment (${problem}); connecting directly.`),
      '',
      '  In the shell that will start the program you want to watch:',
      '',
      envFile ? `      source ${quote(envFile)}` : `      export HTTPS_PROXY=${proxy.url} HTTP_PROXY=${proxy.url}`,
      '',
      ui ? `  Live dashboard: ${ui.url}` : null,
      '  Press Ctrl-C here to stop and see the report.',
      '',
      '',
    ]
      .filter((line) => line !== null)
      .join('\n'),
  );

  if (!settings.quiet) proxy.on('record', (record) => {
    try {
      stderr.write(`${renderLine(record, { color })}\n`);
    } catch {
      session.internal.errors++;
    }
  });

  await new Promise((resolve) => {
    process.once('SIGINT', resolve);
    process.once('SIGTERM', resolve);
  });

  await settle(proxy, 200);
  proxy.flush();
  const summary = summarizeSession(session, { command: 'blabbermouth proxy', exitCode: null });
  const records = proxy.records.map(publicRecord);
  if (!settings.quiet) stderr.write(`\n${renderTerminal(summary, { color, width: stderr.columns || 100 })}\n`);
  if (settings.save !== false) {
    try {
      saveRun(summary, proxy.records);
    } catch {
      /* not being able to save is not a failure */
    }
  }
  writeOutputs(options, summary, records, stdout);
  if (ui) await ui.close();
  await session.stop();
  removeSafetyNet();
  return settings.failOnLeak && summary.leaks.some((l) => l.active && l.severity !== 'low') ? 3 : 0;
}

module.exports = { serveProxy };
