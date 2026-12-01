'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const tls = require('node:tls');
const { EphemeralCA } = require('../src/ca');
const { buildChildEnv, writeCaFiles, trustedRoots } = require('../src/env');

test('the child environment points every common runtime at the proxy and the CA', () => {
  const env = buildChildEnv({ PATH: '/usr/bin', NO_PROXY: 'internal.corp', HTTPS_PROXY: 'http://corp-proxy:3128' }, { proxyUrl: 'http://127.0.0.1:9999', caPath: '/t/ca.pem', bundlePath: '/t/bundle.pem' });
  for (const name of ['HTTP_PROXY', 'http_proxy', 'HTTPS_PROXY', 'https_proxy', 'ALL_PROXY', 'all_proxy']) assert.equal(env[name], 'http://127.0.0.1:9999', name);
  assert.equal(env.NO_PROXY, 'localhost,127.0.0.1,::1');
  assert.equal(env.no_proxy, env.NO_PROXY);
  assert.equal(env.NODE_EXTRA_CA_CERTS, '/t/ca.pem');
  assert.equal(env.NODE_USE_ENV_PROXY, '1');
  for (const name of ['SSL_CERT_FILE', 'REQUESTS_CA_BUNDLE', 'CURL_CA_BUNDLE', 'GIT_SSL_CAINFO', 'PIP_CERT', 'AWS_CA_BUNDLE', 'CARGO_HTTP_CAINFO']) assert.equal(env[name], '/t/bundle.pem', name);
  assert.equal(env.PATH, '/usr/bin');
  assert.equal(env.BLABBERMOUTH, '1');

  const plain = buildChildEnv({}, { proxyUrl: 'http://127.0.0.1:9999', intercept: false });
  assert.equal(plain.HTTPS_PROXY, 'http://127.0.0.1:9999');
  assert.equal(plain.NODE_EXTRA_CA_CERTS, undefined);
  assert.equal(plain.SSL_CERT_FILE, undefined);
});

test('CA files contain only public certificates and are private to the user', () => {
  const ca = new EphemeralCA();
  const extraDir = fs.mkdtempSync(path.join(os.tmpdir(), 'blab-extra-'));
  const corporate = new EphemeralCA({ organization: 'Corporate Root' }).caCertPem;
  const extraFile = path.join(extraDir, 'corp.pem');
  fs.writeFileSync(extraFile, corporate);
  const files = writeCaFiles(ca.caCertPem, { env: { NODE_EXTRA_CA_CERTS: extraFile } });
  try {
    const caText = fs.readFileSync(files.caPath, 'utf8');
    const bundle = fs.readFileSync(files.bundlePath, 'utf8');
    assert.ok(caText.includes(ca.caCertPem.trim()));
    assert.ok(caText.includes(corporate.trim()), 'a CA the user already added is kept');
    assert.ok(bundle.includes(ca.caCertPem.trim()) && bundle.includes(corporate.trim()));
    assert.ok(bundle.includes(tls.rootCertificates[0].trim()), 'the usual public roots are still trusted');
    for (const text of [caText, bundle]) assert.ok(!/PRIVATE KEY/.test(text));
    if (process.platform !== 'win32') {
      assert.equal(fs.statSync(files.dir).mode & 0o777, 0o700);
      assert.equal(fs.statSync(files.caPath).mode & 0o777, 0o600);
    }
    files.cleanup();
    assert.equal(fs.existsSync(files.dir), false);
  } finally {
    fs.rmSync(extraDir, { recursive: true, force: true });
  }
});

test('trusted roots are deduplicated and tolerate missing files', () => {
  const roots = trustedRoots({ SSL_CERT_FILE: '/definitely/not/here.pem' });
  assert.ok(roots.length >= tls.rootCertificates.length);
  assert.equal(new Set(roots).size, roots.length);
});
