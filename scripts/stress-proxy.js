#!/usr/bin/env node
'use strict';
// The proxy half of the stress harness, in its own process so that its
// memory and file descriptors can be measured apart from the load generator.
// Started by scripts/stress.js; talks to it over the IPC channel.

const fs = require('node:fs');
const { monitorEventLoopDelay } = require('node:perf_hooks');
const { EphemeralCA } = require('../src/ca');
const { BlabProxy } = require('../src/proxy');
const { Scanner } = require('../src/scan');
const { Aggregator } = require('../src/report');
const { fakeWires } = require('../test/helpers');

const [securePort, h1onlyPort, plainPort, originCaFile] = process.argv.slice(2);
const uncaught = [];
process.on('uncaughtException', (err) => uncaught.push(String(err && err.stack)));
process.on('unhandledRejection', (err) => uncaught.push(String(err && err.stack)));

const openFds = () => {
  try {
    return fs.readdirSync('/dev/fd').length;
  } catch {
    return -1;
  }
};

(async () => {
  const ca = new EphemeralCA();
  const proxy = new BlabProxy({
    ca,
    scanner: new Scanner(fakeWires()),
    upstreamCa: [fs.readFileSync(originCaFile, 'utf8')],
    passthrough: ['opaque.example.test'],
    ...(process.env.BLAB_H2_IDLE_MS ? { h2IdleMs: Number(process.env.BLAB_H2_IDLE_MS) } : {}),
    connectOverride: (host, port) => {
      if (port === 80) return { host: '127.0.0.1', port: Number(plainPort) };
      if (host.endsWith('h1only.test')) return { host: '127.0.0.1', port: Number(h1onlyPort) };
      return { host: '127.0.0.1', port: Number(securePort) };
    },
  });
  // The same incremental summary the real command keeps.
  const aggregator = Aggregator ? new Aggregator() : null;
  if (aggregator) proxy.on('record', (record) => aggregator.add(record));
  await proxy.listen();
  const delay = monitorEventLoopDelay({ resolution: 5 });
  delay.enable();

  process.on('message', async (message) => {
    if (message.type === 'stats') {
      if (global.gc) global.gc();
      const memory = process.memoryUsage();
      const summary = aggregator ? aggregator.result({}) : null;
      process.send({
        type: 'stats',
        id: message.id,
        heap: memory.heapUsed,
        rss: memory.rss,
        external: memory.external,
        fds: openFds(),
        records: proxy.records.length,
        open: proxy._open.size,
        loopMax: delay.max / 1e6,
        loopP99: delay.percentile(99) / 1e6,
        uncaught,
        totalRequests: summary ? summary.totals.requests : proxy.records.length,
        hosts: summary ? summary.totals.hosts : null,
        contexts: ca._contexts ? ca._contexts.size : null,
        upstreamPools: proxy._liveUpstreams.size,
        h2Sessions: [...proxy._liveUpstreams].reduce((sum, u) => sum + u.h2.size, 0),
      });
      delay.reset();
    } else if (message.type === 'close') {
      await proxy.close();
      await new Promise((resolve) => setTimeout(resolve, 300)); // let closed sockets be reaped
      process.send({ type: 'closed', fds: openFds(), handles: process._getActiveHandles().length, kinds: process._getActiveHandles().map((h) => h.constructor.name + (h.remotePort ? ':' + h.remotePort : '') + (h.destroyed ? '(destroyed)' : '')).join(' ') });
      process.exit(0);
    }
  });
  process.send({ type: 'ready', port: proxy.port, caPem: ca.caCertPem });
})();
