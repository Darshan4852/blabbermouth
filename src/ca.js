'use strict';
// An ephemeral certificate authority.
//
// A new CA key pair is generated in memory for every run. The private key is
// never written to disk and is gone when the process exits; only the public
// certificate is handed to the child process (through env vars such as
// NODE_EXTRA_CA_CERTS). Nothing is installed in any system trust store.

const crypto = require('node:crypto');
const net = require('node:net');
const tls = require('node:tls');
const { seq, set, octets, bool, utf8, int, bits, oid, utcTime, explicit, implicit, pem } = require('./der');

const OID = {
  ecdsaWithSha256: '1.2.840.10045.4.3.2',
  commonName: '2.5.4.3',
  organization: '2.5.4.10',
  subjectKeyIdentifier: '2.5.29.14',
  keyUsage: '2.5.29.15',
  subjectAltName: '2.5.29.17',
  basicConstraints: '2.5.29.19',
  authorityKeyIdentifier: '2.5.29.35',
  extKeyUsage: '2.5.29.37',
  serverAuth: '1.3.6.1.5.5.7.3.1',
};

const DAY = 24 * 60 * 60 * 1000;

function distinguishedName(commonName, organization) {
  return seq(
    set(seq(oid(OID.organization), utf8(organization))),
    set(seq(oid(OID.commonName), utf8(commonName.slice(0, 64)))),
  );
}

function extension(id, critical, value) {
  return seq(oid(id), ...(critical ? [bool(true)] : []), octets(value));
}

function ipToBytes(ip) {
  if (net.isIPv4(ip)) return Buffer.from(ip.split('.').map(Number));
  // IPv6: expand "::" and convert each group to two bytes.
  let [head, tail] = ip.split('::');
  const headParts = head ? head.split(':') : [];
  const tailParts = tail ? tail.split(':') : [];
  // An embedded IPv4 suffix (::ffff:1.2.3.4) becomes two groups.
  const expandV4 = (parts) => {
    const last = parts[parts.length - 1];
    if (last && last.includes('.')) {
      const b = last.split('.').map(Number);
      parts.splice(parts.length - 1, 1, ((b[0] << 8) | b[1]).toString(16), ((b[2] << 8) | b[3]).toString(16));
    }
    return parts;
  };
  expandV4(headParts);
  expandV4(tailParts);
  const missing = tail === undefined ? 0 : 8 - headParts.length - tailParts.length;
  const groups = [...headParts, ...Array(missing).fill('0'), ...tailParts];
  const out = Buffer.alloc(16);
  groups.forEach((g, i) => out.writeUInt16BE(parseInt(g || '0', 16), i * 2));
  return out;
}

function keyId(spkiDer) {
  return crypto.createHash('sha1').update(spkiDer).digest();
}

function signCertificate({ subject, issuer, spki, signingKey, notBefore, notAfter, extensions }) {
  const signatureAlgorithm = seq(oid(OID.ecdsaWithSha256));
  const serial = crypto.randomBytes(16);
  serial[0] = (serial[0] & 0x7f) | 0x01; // positive and non-zero
  const tbs = seq(
    explicit(0, int(2)), // version 3
    int(serial),
    signatureAlgorithm,
    issuer,
    seq(utcTime(notBefore), utcTime(notAfter)),
    subject,
    spki,
    explicit(3, seq(...extensions)),
  );
  const signature = crypto.sign('sha256', tbs, signingKey); // DER-encoded ECDSA-Sig-Value
  return seq(tbs, signatureAlgorithm, bits(signature));
}

function generateKey() {
  return crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
}

class EphemeralCA {
  constructor({ organization = 'blabbermouth (ephemeral, local only)', now = Date.now(), maxContexts = 256 } = {}) {
    this.organization = organization;
    this.now = now;
    this.maxContexts = maxContexts;

    const caKey = generateKey();
    this._caPrivateKey = caKey.privateKey;
    this._caSpki = caKey.publicKey.export({ type: 'spki', format: 'der' });
    this._caName = distinguishedName(`blabbermouth ephemeral CA ${crypto.randomBytes(4).toString('hex')}`, organization);
    this._caKeyId = keyId(this._caSpki);

    const caDer = signCertificate({
      subject: this._caName,
      issuer: this._caName,
      spki: this._caSpki,
      signingKey: this._caPrivateKey,
      notBefore: new Date(now - DAY),
      notAfter: new Date(now + 30 * DAY),
      extensions: [
        extension(OID.basicConstraints, true, seq(bool(true))),
        extension(OID.keyUsage, true, bits(Buffer.from([0x06]), 1)), // keyCertSign | cRLSign
        extension(OID.subjectKeyIdentifier, false, octets(this._caKeyId)),
      ],
    });
    this.caCertPem = pem('CERTIFICATE', caDer);

    // One key pair is shared by every leaf certificate of this run.
    const leafKey = generateKey();
    this._leafSpki = leafKey.publicKey.export({ type: 'spki', format: 'der' });
    this._leafKeyPem = leafKey.privateKey.export({ type: 'pkcs8', format: 'pem' });
    this._contexts = new Map();
  }

  // Mint a server certificate for one hostname or IP address.
  leafCertPem(host) {
    const isIp = net.isIP(host) !== 0;
    const altName = isIp ? implicit(7, ipToBytes(host)) : implicit(2, Buffer.from(host, 'latin1'));
    const der = signCertificate({
      subject: distinguishedName(host, this.organization),
      issuer: this._caName,
      spki: this._leafSpki,
      signingKey: this._caPrivateKey,
      notBefore: new Date(this.now - DAY),
      notAfter: new Date(this.now + 14 * DAY),
      extensions: [
        extension(OID.basicConstraints, true, seq()),
        extension(OID.keyUsage, true, bits(Buffer.from([0x80]), 7)), // digitalSignature
        extension(OID.extKeyUsage, false, seq(oid(OID.serverAuth))),
        extension(OID.subjectAltName, false, seq(altName)),
        extension(OID.subjectKeyIdentifier, false, octets(keyId(this._leafSpki))),
        extension(OID.authorityKeyIdentifier, false, seq(implicit(0, this._caKeyId))),
      ],
    });
    return pem('CERTIFICATE', der);
  }

  // TLS context (certificate + key) for a host. The most recently used ones
  // are cached; a program that visits thousands of hosts must not make us
  // hold thousands of contexts, and minting one again takes under a millisecond.
  contextFor(host) {
    const key = String(host).toLowerCase();
    let ctx = this._contexts.get(key);
    if (ctx) {
      this._contexts.delete(key); // re-inserted below: Map order is our recency list
    } else {
      ctx = tls.createSecureContext({ key: this._leafKeyPem, cert: this.leafCertPem(key) });
      if (this._contexts.size >= this.maxContexts) this._contexts.delete(this._contexts.keys().next().value);
    }
    this._contexts.set(key, ctx);
    return ctx;
  }
}

module.exports = { EphemeralCA, ipToBytes };
