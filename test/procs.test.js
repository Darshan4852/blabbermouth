'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { once } = require('node:events');
const { ProcessResolver, parseNetstat, parseSs, parseLsof, parsePs, isGoBinary, baseName, resolveExecutable } = require('../src/procs');

test('macOS netstat output is parsed into port owners', () => {
  const output = [
    'Active Internet connections (including servers)',
    'Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)          rxbytes      txbytes  rhiwat  shiwat          process:pid    state  options           gencnt    flags   flags1 usecnt rtncnt fltrs',
    'tcp4       0      0  127.0.0.1.52852        127.0.0.1.8899         ESTABLISHED         1624          323  407808  146988             curl:60946  00102 00000000 00000000018bbaaa 00000080 04000900      2      0 000000',
    'tcp4       0      0  127.0.0.1.8899         127.0.0.1.52852        ESTABLISHED          906          682  408192  146988             node:89156  00102 0000000c 00000000018bbaab 00000080 01000800      2      0 000000',
    'tcp4       0      0  127.0.0.1.52900        127.0.0.1.8899         ESTABLISHED            0            0  407808  146988   Google Chrome H:777    00102 00000000 00000000018bbaac 00000080 04000900      2      0 000000',
    'tcp4       0      0  192.168.0.106.52857    192.168.0.1.445        ESTABLISHED          670          281  131648  131768      kernel_task:0      00082 00000008 00000000018bbbb0 00000002 04100900      3      0 000000',
    'tcp6       0      0  ::1.52901              ::1.8899               ESTABLISHED            0            0  407808  146988           python3.13:4242  00102 00000000 00000000018bbaad 00000080 04000900      2      0 000000',
  ].join('\n');
  assert.deepEqual([...parseNetstat(output, 8899)], [
    [52852, { pid: 60946, name: 'curl' }],
    [52900, { pid: 777, name: 'Google Chrome H' }],
    [52901, { pid: 4242, name: 'python3.13' }],
  ]);
});

test('Linux ss output is parsed into port owners', () => {
  const output = [
    'ESTAB 0 0 127.0.0.1:41000 127.0.0.1:8899 users:(("curl",pid=1234,fd=5))',
    'ESTAB 0 0 127.0.0.1:8899 127.0.0.1:41000 users:(("node",pid=99,fd=21))',
    'ESTAB 0 0 [::ffff:127.0.0.1]:41002 [::ffff:127.0.0.1]:8899 users:(("python3",pid=1300,fd=3),("python3",pid=1301,fd=3))',
    'ESTAB 0 0 10.0.0.5:55000 93.184.216.34:443 users:(("wget",pid=1,fd=3))',
    'ESTAB 0 0 127.0.0.1:41004 127.0.0.1:8899',
  ].join('\n');
  assert.deepEqual([...parseSs(output, 8899)], [
    [41000, { pid: 1234, name: 'curl' }],
    [41002, { pid: 1300, name: 'python3' }],
  ]);
});

test('lsof field output is parsed into port owners', () => {
  const output = ['p60946', 'ccurl', 'n127.0.0.1:52852->127.0.0.1:8899', 'p89156', 'cnode', 'n127.0.0.1:8899->127.0.0.1:52852', 'n*:8899', 'p4242', 'cpython3.13', 'n[::1]:52901->[::1]:8899'].join('\n');
  assert.deepEqual([...parseLsof(output, 8899)], [
    [52852, { pid: 60946, name: 'curl' }],
    [52901, { pid: 4242, name: 'python3.13' }],
  ]);
});

test('ps output and process names are normalised', () => {
  const table = parsePs('    1     0 /sbin/launchd\n  501   400 -zsh\n 8985   501 /Applications/Visual Studio Code.app/Contents/MacOS/Electron\n 9000  8985 npm view left-pad version\n');
  assert.deepEqual(table.get(9000), { ppid: 8985, comm: 'npm view left-pad version' });
  assert.equal(baseName('-zsh'), 'zsh');
  assert.equal(baseName('/Applications/Visual Studio Code.app/Contents/MacOS/Electron'), 'Electron');
  assert.equal(baseName('npm view left-pad version'), 'npm');
  assert.equal(baseName('/opt/homebrew/bin/gh'), 'gh');
});

test('bare program names are resolved through PATH', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'blab-path-'));
  try {
    fs.writeFileSync(path.join(dir, 'mytool'), '#!/bin/sh\n', { mode: 0o755 });
    assert.equal(resolveExecutable('mytool', `/nonexistent${path.delimiter}${dir}`), path.join(dir, 'mytool'));
    assert.equal(resolveExecutable('mytool --flag', dir), path.join(dir, 'mytool'));
    assert.equal(resolveExecutable('/abs/path/tool', dir), '/abs/path/tool');
    assert.equal(resolveExecutable('missing', dir), '');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('Go binaries are recognised by their build-info marker, wherever it sits', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'blab-go-'));
  try {
    const marker = Buffer.from('\xff Go buildinf:', 'latin1');
    const go = path.join(dir, 'go-like');
    // Straddle the 1 MB read boundary on purpose.
    fs.writeFileSync(go, Buffer.concat([Buffer.alloc(1024 * 1024 - 5, 0x41), marker, Buffer.alloc(4096, 0x42)]));
    const notGo = path.join(dir, 'not-go');
    fs.writeFileSync(notGo, Buffer.alloc(3 * 1024 * 1024, 0x43));
    assert.equal(await isGoBinary(go), true);
    assert.equal(await isGoBinary(notGo), false);
    assert.equal(await isGoBinary(path.join(dir, 'missing')), false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('a live connection is traced back to the process that made it', { skip: !['darwin', 'linux'].includes(process.platform) }, async () => {
  const server = net.createServer((socket) => socket.on('error', () => {}));
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const { port } = server.address();
  // A child that connects and then waits, the way a client holds a proxy connection open.
  const child = spawn(process.execPath, ['-e', `const s = require('net').connect(${port}, '127.0.0.1'); s.on('connect', () => console.log(s.localPort)); setTimeout(() => {}, 30000);`], { stdio: ['ignore', 'pipe', 'inherit'] });
  try {
    const [line] = await once(child.stdout, 'data');
    const clientPort = Number(String(line).trim());
    const resolver = new ProcessResolver({ proxyPort: port, rootPid: child.pid });
    const [client, again, nobody] = await Promise.all([resolver.lookup(clientPort), resolver.lookup(clientPort), resolver.lookup(1)]);
    assert.ok(client, 'the connection owner was found');
    assert.equal(client.pid, child.pid);
    assert.equal(client.name, path.basename(process.execPath));
    assert.equal(client.root, true);
    assert.equal(client.go, false);
    assert.deepEqual(client.chain, [path.basename(process.execPath)]);
    assert.deepEqual(again, client);
    assert.equal(nobody, null);
  } finally {
    child.kill();
    server.close();
  }
});
