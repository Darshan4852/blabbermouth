'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { version } = require('../package.json');

const HELP = `blabbermouth ${version}
See everything a command sends to the internet, and catch it leaking your
email, your keys or your device ID.

Usage
  blabbermouth [options] -- <command> [args...]
  blabbermouth demo                                   watch a deliberately leaky pretend tool (stays on 127.0.0.1)
  blabbermouth last [--json <file>] [--html <file>]   show the previous report again
  blabbermouth runs                                   list the saved reports
  blabbermouth dashboard                              read the saved reports in the browser
  blabbermouth delete <number> | all                  delete saved reports (asks first; --yes does not)
  blabbermouth tripwires                              list what is being watched for
  blabbermouth forget                                 retry decrypting programs that refused it before
  blabbermouth proxy [options]                        run only the proxy, for apps you start yourself

Stop leaks
  --redact               replace your email, name, hostname and device IDs before they leave
  --block                refuse requests that would leak personal data or a secret
  --allow <hosts>        only these hosts may be contacted (comma-separated, *.example.com)
  --deny <hosts>         never contact these hosts
  --trust <hosts>        secrets may be sent to these hosts (a gateway or mirror you use)

What to watch
  --watch <text>         also watch for this exact text (repeatable)
  --no-identity          do not watch for your email, name, username, hostname, repo
  --no-device            do not watch for hardware and MAC identifiers
  --no-secrets           do not watch for secrets from the environment and credential files
  --passthrough <hosts>  never decrypt traffic to these hosts
  --no-intercept         decrypt nothing: only report who was contacted and how much

Output
  --live                 print each request as it happens
  --ui                   live dashboard in the browser
  --json <file>          write the report as JSON ("-" for stdout)
  --html <file>          write a self-contained HTML report
  --har <file>           write a HAR file (values masked, no bodies)
  --quiet                no banner and no report
  --fail-on-leak         exit with status 3 if personal data or a secret leaked
  --no-save              do not keep this run in ~/.blabbermouth

Other
  --no-h2                offer only HTTP/1.1 to the command
  --insecure             do not verify the certificates of the servers contacted
  --port <n>             proxy port (default: a free one)
  --upstream-proxy <url> reach the internet through this HTTP proxy (default: HTTPS_PROXY,
                         HTTP_PROXY or ALL_PROXY from your environment, minus NO_PROXY)
  --no-upstream-proxy    connect to servers directly, even if those variables are set
  -h, --help   -v, --version

Examples
  blabbermouth -- npm install
  blabbermouth --redact -- claude
  blabbermouth --fail-on-leak --quiet -- ./build.sh
`;

const VALUE_FLAGS = new Set(['allow', 'deny', 'trust', 'watch', 'passthrough', 'json', 'html', 'har', 'port', 'upstream-proxy']);
const BOOLEAN_FLAGS = new Set([
  'redact', 'block', 'live', 'ui', 'quiet', 'fail-on-leak', 'insecure', 'help', 'version',
  'no-identity', 'no-device', 'no-secrets', 'no-intercept', 'no-save', 'no-h2', 'no-color', 'yes', 'no-upstream-proxy',
]);

class UsageError extends Error {}

// Options come first; everything from the first word that is not an option
// (or after "--") is the command, flags and all.
// Subcommands take their options after the name too (`blabbermouth last --html
// report.html`). Without this, the options ended option parsing and the whole
// line ran as a command: the system's own `last`, for one.
const SUBCOMMANDS = new Set(['demo', 'last', 'runs', 'dashboard', 'delete', 'tripwires', 'forget', 'proxy']);

function parseArgs(argv) {
  const options = { watch: [] };
  let explicit = false; // was there a "--"?
  let i = 0;
  const words = []; // a subcommand and its arguments
  for (; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--') {
      if (words.length) return { options, rest: [...words, ...argv.slice(i)], explicit: false };
      explicit = true;
      i++;
      break;
    }
    if (arg === '-h') options.help = true;
    else if (arg === '-v') options.version = true;
    else if (arg.startsWith('--')) {
      const eq = arg.indexOf('=');
      const name = eq === -1 ? arg.slice(2) : arg.slice(2, eq);
      if (BOOLEAN_FLAGS.has(name)) {
        options[name] = true;
      } else if (VALUE_FLAGS.has(name)) {
        const value = eq === -1 ? argv[++i] : arg.slice(eq + 1);
        if (value === undefined) throw new UsageError(`--${name} needs a value`);
        if (name === 'watch') options.watch.push(value);
        else options[name] = value;
      } else {
        throw new UsageError(`unknown option ${arg}`);
      }
    } else if (arg.startsWith('-') && arg.length > 1) {
      throw new UsageError(`unknown option ${arg}`);
    } else if (words.length || SUBCOMMANDS.has(arg)) {
      words.push(arg);
    } else {
      break;
    }
  }
  if (words.length) return { options, rest: [...words, ...argv.slice(i)], explicit };
  return { options, rest: argv.slice(i), explicit };
}

const list = (value) => (value ? String(value).split(',').map((s) => s.trim()).filter(Boolean) : null);

function sessionOptions(options) {
  const port = options.port === undefined ? 0 : Number(options.port);
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new UsageError('--port must be a number between 0 and 65535');
  return {
    redact: !!options.redact,
    block: !!options.block,
    allow: list(options.allow),
    deny: list(options.deny),
    trust: list(options.trust) || [],
    passthrough: list(options.passthrough) || [],
    watch: options.watch,
    identity: !options['no-identity'],
    device: !options['no-device'],
    secrets: !options['no-secrets'],
    intercept: !options['no-intercept'],
    h2: !options['no-h2'],
    insecure: !!options.insecure,
    upstreamProxy: options['no-upstream-proxy'] ? false : options['upstream-proxy'] || undefined,
    port,
    live: !!options.live,
    quiet: !!options.quiet,
    save: !options['no-save'],
    failOnLeak: !!options['fail-on-leak'],
    color: options['no-color'] ? false : undefined,
  };
}

function writeOutputs(options, summary, records, stdout) {
  if (options.json) {
    const text = JSON.stringify({ summary, records }, null, 2);
    if (options.json === '-') stdout.write(`${text}\n`);
    else fs.writeFileSync(options.json, text);
  }
  if (options.html) fs.writeFileSync(options.html, require('./html').renderHtml(summary, records));
  if (options.har) fs.writeFileSync(options.har, JSON.stringify(require('./har').toHar(summary, records), null, 2));
}

function mask(value, kind) {
  if (kind === 'secret') return `${'•'.repeat(8)} (${value.length} characters)`;
  if (kind === 'email') {
    const [user, domain] = value.split('@');
    return `${user.slice(0, 1)}${'•'.repeat(Math.max(1, user.length - 1))}@${domain}`;
  }
  if (value.length <= 4) return '•'.repeat(value.length);
  return `${value.slice(0, 2)}${'•'.repeat(Math.min(12, value.length - 4))}${value.slice(-2)}`;
}

function describeRun(run) {
  if (run.requests === null) return `${run.id}  (damaged)`;
  const when = run.startedAt ? new Date(run.startedAt).toLocaleString() : '';
  return `${when.padEnd(24)} ${String(run.verdictWord).padEnd(13)} ${run.command}`;
}

// `blabbermouth delete 3`, numbered as `blabbermouth runs` lists them.
async function deleteSaved(which, options, { stdout, stderr, stdin }) {
  const { listRuns, deleteRuns } = require('./store');
  const runs = listRuns();
  const run = which === 'all' ? null : runs[Number(which) - 1];
  if (which === 'all' ? !runs.length : !run) {
    stderr.write(which === 'all' ? 'blabbermouth: no saved runs\n' : `blabbermouth: there is no saved run ${which} (see: blabbermouth runs)\n`);
    return 1;
  }
  stderr.write(run ? `  ${describeRun(run)}\n` : `  all ${runs.length} saved runs\n`);
  if (!options.yes) {
    if (!stdin.isTTY) {
      stderr.write('blabbermouth: not deleted; there is nobody to ask (use --yes)\n');
      return 1;
    }
    const rl = require('node:readline/promises').createInterface({ input: stdin, output: stderr });
    const answer = await rl.question('Delete for good? [y/N] ');
    rl.close();
    if (!/^y(es)?$/i.test(answer.trim())) {
      stderr.write('Kept.\n');
      return 1;
    }
  }
  // By name, not by number: the list may have changed while we were asking.
  const gone = deleteRuns(run ? run.id : 'all');
  stdout.write(`Deleted ${gone} saved ${gone === 1 ? 'run' : 'runs'}.\n`);
  return 0;
}

// Run a command under watch, with the optional dashboard and file outputs.
async function watch(command, settings, options, { stdout, stderr }) {
  const { runCommand } = require('./run');
  let ui = null;
  if (options.ui) {
    settings.onSession = async (session) => {
      ui = await require('./ui').startUi(session, { command: settings.display || command.join(' ') });
      stderr.write(`blabbermouth: live dashboard at ${ui.url}\n`);
      if (!process.env.BLABBERMOUTH_NO_OPEN) ui.open();
    };
  }
  settings.onFinish = (summary, records) => {
    writeOutputs(options, summary, records, stdout);
    if (ui) ui.finish(summary);
  };
  const result = await runCommand(command, settings, { stderr });
  if (ui) {
    stderr.write(`blabbermouth: the dashboard stays up at ${ui.url}  (Ctrl-C to quit)\n`);
    await ui.untilClosed();
  }
  return result.exitCode;
}

async function main(argv, io = {}) {
  const stdout = io.stdout || process.stdout;
  const stderr = io.stderr || process.stderr;
  let parsed;
  try {
    parsed = parseArgs(argv);
  } catch (err) {
    stderr.write(`blabbermouth: ${err.message}\nTry: blabbermouth --help\n`);
    return 64;
  }
  const { options, rest } = parsed;

  if (options.version) {
    stdout.write(`${version}\n`);
    return 0;
  }
  if (options.help || (rest.length === 0 && argv.length === 0)) {
    stdout.write(HELP);
    return 0;
  }

  try {
    if (rest[0] === 'last' && rest.length === 1) {
      const { loadLastRun } = require('./store');
      const { renderTerminal } = require('./report');
      const run = loadLastRun();
      if (!run) {
        stderr.write('blabbermouth: no saved run yet\n');
        return 1;
      }
      writeOutputs(options, run.summary, run.records, stdout);
      if (options.json !== '-') stdout.write(`${renderTerminal(run.summary, { color: !!stdout.isTTY && !process.env.NO_COLOR && !options['no-color'], width: stdout.columns || 100 })}\n`);
      return 0;
    }

    if (rest[0] === 'runs' && rest.length === 1) {
      const runs = require('./store').listRuns();
      if (!runs.length) stdout.write('No saved runs.\n');
      runs.forEach((run, i) => stdout.write(`${String(i + 1).padStart(3)}  ${describeRun(run)}\n`));
      return 0;
    }

    if (rest[0] === 'delete' && rest.length === 2 && /^(all|\d+)$/.test(rest[1]) && !parsed.explicit) {
      return await deleteSaved(rest[1], options, { stdout, stderr, stdin: io.stdin || process.stdin });
    }

    if (rest[0] === 'dashboard' && rest.length === 1) {
      const ui = await require('./ui').startUi(null);
      stderr.write(`blabbermouth: saved runs at ${ui.url}  (Ctrl-C to quit)\n`);
      if (!process.env.BLABBERMOUTH_NO_OPEN) ui.open();
      await ui.untilClosed();
      return 0;
    }

    if (rest[0] === 'tripwires' && rest.length === 1) {
      const { collectTripwires } = require('./tripwires');
      const wires = await collectTripwires({ watch: options.watch, identity: !options['no-identity'], device: !options['no-device'], secrets: !options['no-secrets'] });
      stdout.write(`${wires.length} tripwires. Values stay on this machine and are shown masked.\n\n`);
      for (const wire of wires) stdout.write(`  ${wire.severity.padEnd(7)} ${wire.label.padEnd(46)} ${mask(wire.value, wire.kind)}\n`);
      return 0;
    }

    if (rest[0] === 'demo' && rest.length === 1) {
      const { demoSetup, INTRO } = require('./demo');
      const demo = await demoSetup();
      if (!options.quiet) stderr.write(`\n${INTRO}\n`);
      try {
        const settings = { ...sessionOptions(options), save: false, env: demo.env, display: demo.display, proxyOptions: demo.proxyOptions };
        await watch(demo.command, settings, options, { stdout, stderr });
      } finally {
        demo.internet.close();
      }
      if (!options.quiet) stderr.write('That was a pretend tool talking to a pretend internet. Now try a real one:\n\n    blabbermouth -- <your command>\n\n');
      return 0;
    }

    if (rest[0] === 'forget' && rest.length === 1) {
      require('./store').forgetUntrusting();
      stdout.write('Forgot which programs refused interception. They will be tried again.\n');
      return 0;
    }

    if (rest[0] === 'proxy' && rest.length === 1) {
      return await require('./serve').serveProxy(sessionOptions(options), options, { stdout, stderr, writeOutputs });
    }

    if (rest.length === 0) {
      stderr.write('blabbermouth: no command given\nTry: blabbermouth -- <command>\n');
      return 64;
    }

    return await watch(rest, sessionOptions(options), options, { stdout, stderr });
  } catch (err) {
    if (err instanceof UsageError) {
      stderr.write(`blabbermouth: ${err.message}\n`);
      return 64;
    }
    if (err && err.code === 'EADDRINUSE') {
      stderr.write(`blabbermouth: port ${err.port} is already in use; choose another with --port, or leave --port out to use a free one\n`);
      return 69;
    }
    throw err;
  }
}

module.exports = { main, parseArgs, sessionOptions, HELP, UsageError };
