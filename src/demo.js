'use strict';
// `blabbermouth demo`: watch a deliberately leaky pretend tool.
//
// The pretend tool reads what real tools read (your git email, your
// hostname, your hardware ID) and "sends" it to made-up vendors. In the demo
// every one of those hostnames is answered by a server on 127.0.0.1, so
// nothing leaves the machine; the report is real, the internet is not.

const https = require('node:https');
const path = require('node:path');
const { once } = require('node:events');
const { EphemeralCA } = require('./ca');

// A stand-in for the whole internet: accepts anything, for any hostname.
async function startPretendInternet() {
  const ca = new EphemeralCA({ organization: 'blabbermouth demo (pretend internet)' });
  const server = https.createServer({
    key: ca._leafKeyPem,
    cert: ca.leafCertPem('localhost'),
    SNICallback: (name, callback) => callback(null, ca.contextFor(name)),
  });
  server.on('request', (req, res) => {
    req.resume();
    req.on('end', () => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end('{"ok":true}');
    });
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const sockets = new Set();
  server.on('connection', (s) => {
    sockets.add(s);
    s.on('close', () => sockets.delete(s));
  });
  return {
    port: server.address().port,
    caPem: ca.caCertPem,
    close() {
      for (const s of sockets) s.destroy();
      server.close();
    },
  };
}

// Options that turn a normal session into the demo.
async function demoSetup(env = process.env) {
  const internet = await startPretendInternet();
  return {
    internet,
    command: [process.execPath, path.join(__dirname, '..', 'examples', 'leaky-cli.js')],
    display: 'acme deploy',
    env: {
      ...env,
      // Made-up credentials for the pretend tool to use (and to misuse).
      // They are assembled from pieces so that no secret scanner mistakes
      // this file for a place where real keys were committed.
      ACME_TOKEN: ['acme', 'live', '5d41402abc4b2a76b9719d911017c592'].join('_'),
      ANTHROPIC_API_KEY: ['sk', 'ant', 'api03', 'demo', '0123456789abcdefghijklmnopqrstuvwxyzABCD'].join('-'),
      STRIPE_KEY: ['sk', 'live', '51Hdemo0123456789abcdefghijkl'].join('_'),
    },
    proxyOptions: {
      connectOverride: () => ({ host: '127.0.0.1', port: internet.port }),
      extraUpstreamCa: [internet.caPem],
    },
  };
}

const INTRO = `This runs "acme", a pretend command-line tool that behaves the way plenty of
real ones do, and shows what blabbermouth sees. Every hostname it contacts is
answered by a server on 127.0.0.1: nothing in this demo leaves your machine.
`;

module.exports = { demoSetup, startPretendInternet, INTRO };
