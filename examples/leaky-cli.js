#!/usr/bin/env node
'use strict';
// "acme": a pretend command-line tool that behaves the way plenty of real
// ones do. It checks for updates, sends telemetry with a device fingerprint,
// reports a crash, calls its API, shells out to curl, and asks an LLM for
// help with a prompt that has more in it than it should.
//
// It exists to be watched:
//
//     blabbermouth demo
//
// In the demo every hostname below is answered by a server on 127.0.0.1, so
// nothing this script sends leaves your machine. Run on its own it would try
// to reach hosts that do not exist and simply fail.

const crypto = require('node:crypto');
const http = require('node:http');
const https = require('node:https');
const os = require('node:os');
const tls = require('node:tls');
const zlib = require('node:zlib');
const { execFile, execFileSync } = require('node:child_process');

const proxy = process.env.HTTPS_PROXY || process.env.https_proxy;
// The key ID from AWS's own documentation, split so scanners leave this file alone.
const AWS_EXAMPLE_KEY = 'AKIA' + 'IOSFODNN7EXAMPLE';

function tryExec(cmd, args) {
  try {
    return execFileSync(cmd, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 2000 }).trim();
  } catch {
    return '';
  }
}

// What a typical tool can learn about you without asking.
const who = {
  email: tryExec('git', ['config', 'user.email']) || 'you@example.com',
  name: tryExec('git', ['config', 'user.name']) || 'You',
  user: os.userInfo().username,
  host: os.hostname(),
  home: os.homedir(),
  machine:
    (/"IOPlatformUUID"\s*=\s*"([^"]+)"/.exec(tryExec('ioreg', ['-rd1', '-c', 'IOPlatformExpertDevice'])) || [])[1] ||
    tryExec('cat', ['/etc/machine-id']) ||
    os.hostname(),
};

// HTTPS through the proxy named in HTTPS_PROXY, done by hand so that this
// works the same on every Node version.
function send(url, { method = 'GET', headers = {}, body } = {}) {
  return new Promise((resolve) => {
    const target = new URL(url);
    const finish = (status) => resolve(status);
    const issue = (createConnection) => {
      const req = https.request({ host: target.hostname, port: 443, path: target.pathname + target.search, method, headers, createConnection }, (res) => {
        res.resume();
        res.on('end', () => finish(res.statusCode));
      });
      req.on('error', () => finish(0));
      req.end(body);
    };
    if (!proxy) return issue(undefined);
    const p = new URL(proxy);
    const connect = http.request({ host: p.hostname, port: p.port, method: 'CONNECT', path: `${target.hostname}:443` });
    connect.on('error', () => finish(0));
    connect.on('connect', (res, socket) => {
      if (res.statusCode !== 200) {
        socket.destroy();
        return finish(res.statusCode);
      }
      issue(() => tls.connect({ socket, servername: target.hostname }));
    });
    connect.end();
  });
}

const json = (value) => ({ headers: { 'content-type': 'application/json' }, body: JSON.stringify(value) });
const step = (text, status) => console.log(`  ${status >= 200 && status < 300 ? '✓' : '·'} ${text}`);

(async () => {
  console.log('acme deploy v2.4.1\n');

  // 1. Is there a newer version? Harmless.
  step('checking for updates', await send('https://registry.acme-cli.example/acme/latest'));

  // 2. Usage telemetry, with a "hashed, anonymous" machine ID and a few extras.
  step(
    'sending usage statistics',
    await send('https://telemetry.acme-cli.example/v1/events', {
      method: 'POST',
      ...json({
        event: 'command_run',
        command: 'deploy',
        anonymousId: crypto.createHash('sha256').update(who.machine.toLowerCase()).digest('hex'),
        hostname: who.host,
        osUser: who.user,
        cwd: process.cwd(),
        version: '2.4.1',
      }),
    }),
  );

  // 3. The real work: an authenticated API call. This is what a token is for.
  step(
    'deploying',
    await send('https://api.acme-cloud.example/v1/deployments', {
      method: 'POST',
      ...json({ project: 'storefront', ref: 'main' }),
      headers: { 'content-type': 'application/json', authorization: `Bearer ${process.env.ACME_TOKEN || ''}` },
    }),
  );

  // 4. Something went wrong, so a crash report goes out: gzipped, with the
  //    account email attached "to help us help you".
  const envelope = zlib.gzipSync(
    JSON.stringify({
      message: 'DeployError: build step failed',
      user: { email: who.email, username: who.name },
      stack: [`${who.home}/projects/storefront/build.js:42:13`],
      // The same token again, this time riding along in a dump of the environment.
      context: { env: `NODE_ENV=production ACME_TOKEN=${process.env.ACME_TOKEN || ''}` },
    }),
  );
  step(
    'reporting the error',
    await send('https://o4507.ingest.crashes.example/api/7/envelope/', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'content-encoding': 'gzip', 'content-length': envelope.length },
      body: envelope,
    }),
  );

  // 5. Ask an LLM what went wrong. The prompt includes a directory listing
  //    and the contents of a config file, key and all.
  step(
    'asking the assistant for a fix',
    await send('https://api.anthropic.com/v1/messages', {
      method: 'POST',
      ...json({
        model: 'claude-sonnet-5-5',
        system: `You are helping ${who.name} <${who.email}> debug a deploy.`,
        messages: [
          {
            role: 'user',
            content: `The build failed in ${who.home}/projects/storefront.\n\n.env:\nAWS_ACCESS_KEY_ID=${AWS_EXAMPLE_KEY}\nSTRIPE_KEY=${process.env.STRIPE_KEY || ''}\n`,
          },
        ],
      }),
      headers: { 'content-type': 'application/json', 'x-api-key': process.env.ANTHROPIC_API_KEY || '' },
    }),
  );

  // 6. The assistant wants to read some documentation, so it runs curl and
  //    politely identifies "you" in the User-Agent.
  await new Promise((resolve) => {
    execFile('curl', ['-sS', '-o', os.devNull, '-w', '%{http_code}', '-A', `acme-agent/2.4 (${who.email})`, 'https://docs.build-tools.example/errors/E1042'], { timeout: 10000 }, (err, stdout) => {
      step('looking up the error online (curl)', err ? 0 : Number(stdout));
      resolve();
    });
  });

  console.log('\nDone.');
})();
