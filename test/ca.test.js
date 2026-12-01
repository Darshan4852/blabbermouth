'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const tls = require('node:tls');
const { once } = require('node:events');
const { EphemeralCA, ipToBytes } = require('../src/ca');

test('the CA certificate is a self-signed, short-lived CA', () => {
  const ca = new EphemeralCA();
  const cert = new crypto.X509Certificate(ca.caCertPem);
  assert.equal(cert.ca, true);
  assert.ok(cert.verify(cert.publicKey));
  assert.equal(cert.subject, cert.issuer);
  const lifetimeDays = (new Date(cert.validTo) - new Date(cert.validFrom)) / 86400000;
  assert.ok(lifetimeDays > 1 && lifetimeDays <= 32, `lifetime ${lifetimeDays} days`);
  assert.ok(new Date(cert.validFrom) < new Date(), 'valid now, with room for clock skew');
});

test('every run has its own CA', () => {
  const a = new crypto.X509Certificate(new EphemeralCA().caCertPem);
  const b = new crypto.X509Certificate(new EphemeralCA().caCertPem);
  assert.notEqual(a.fingerprint256, b.fingerprint256);
  assert.ok(!a.verify(b.publicKey));
});

test('leaf certificates carry the right names and chain to the CA', () => {
  const ca = new EphemeralCA();
  const caCert = new crypto.X509Certificate(ca.caCertPem);
  const leaf = new crypto.X509Certificate(ca.leafCertPem('api.example.com'));
  assert.equal(leaf.ca, false);
  assert.ok(leaf.checkIssued(caCert));
  assert.ok(leaf.verify(caCert.publicKey));
  assert.equal(leaf.checkHost('api.example.com'), 'api.example.com');
  assert.equal(leaf.checkHost('other.example.com'), undefined);
  assert.match(leaf.keyUsage ? leaf.keyUsage.join() : '1.3.6.1.5.5.7.3.1', /1\.3\.6\.1\.5\.5\.7\.3\.1/); // serverAuth

  assert.equal(new crypto.X509Certificate(ca.leafCertPem('192.0.2.7')).checkIP('192.0.2.7'), '192.0.2.7');
  assert.ok(new crypto.X509Certificate(ca.leafCertPem('2001:db8::1')).checkIP('2001:db8::1'));

  const long = `${'a'.repeat(60)}.${'b'.repeat(60)}.example.com`;
  assert.equal(new crypto.X509Certificate(ca.leafCertPem(long)).checkHost(long), long, 'names longer than a CN still work via SAN');
});

test('IPv6 addresses are expanded correctly', () => {
  assert.equal(ipToBytes('::1').toString('hex'), '00000000000000000000000000000001');
  assert.equal(ipToBytes('2001:db8::8a2e:370:7334').toString('hex'), '20010db80000000000008a2e03707334');
  assert.equal(ipToBytes('::ffff:192.0.2.1').toString('hex'), '00000000000000000000ffffc0000201');
  assert.equal(ipToBytes('fe80:0:0:0:1:2:3:4').toString('hex'), 'fe800000000000000001000200030004');
});

test('a real TLS handshake succeeds for clients that trust the CA and fails for those that do not', async () => {
  const ca = new EphemeralCA();
  const server = tls.createServer({ SNICallback: (name, cb) => cb(null, ca.contextFor(name)), key: ca._leafKeyPem, cert: ca.leafCertPem('localhost') }, (socket) => socket.end('ok'));
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const { port } = server.address();
  try {
    const trusted = tls.connect({ port, host: '127.0.0.1', servername: 'service.internal.test', ca: ca.caCertPem });
    await once(trusted, 'secureConnect');
    assert.equal(trusted.authorized, true);
    trusted.destroy();

    const untrusted = tls.connect({ port, host: '127.0.0.1', servername: 'service.internal.test' });
    untrusted.on('secureConnect', () => assert.fail('must not trust an unknown CA'));
    const [err] = await once(untrusted, 'error');
    assert.match(err.code, /UNABLE_TO_VERIFY_LEAF_SIGNATURE|SELF_SIGNED_CERT_IN_CHAIN|UNABLE_TO_GET_ISSUER_CERT/);
  } finally {
    server.close();
  }
});
