'use strict';
// The environment handed to the watched command.
//
// There is no single way to tell a program "use this proxy and trust this
// CA", so we set every variable that the common runtimes and tools read.
// Nothing outside the child's environment is touched: no system proxy, no
// keychain, no trust store.

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const tls = require('node:tls');

const CERT = /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g;

function readCerts(file) {
  try {
    if (!file || fs.statSync(file).size > 8 * 1024 * 1024) return [];
    return fs.readFileSync(file, 'utf8').match(CERT) || [];
  } catch {
    return [];
  }
}

// Every CA the user's machine already trusts: Node's bundled roots, the
// operating system store where Node can read it, and any bundle named in the
// environment (corporate networks often add their own).
function trustedRoots(env = process.env) {
  const certs = new Set();
  const add = (list) => {
    for (const pem of list || []) certs.add(String(pem).trim());
  };
  add(tls.rootCertificates);
  if (typeof tls.getCACertificates === 'function') {
    for (const store of ['default', 'system']) {
      try {
        add(tls.getCACertificates(store));
      } catch {
        /* store not available on this platform */
      }
    }
  }
  for (const name of ['NODE_EXTRA_CA_CERTS', 'SSL_CERT_FILE', 'REQUESTS_CA_BUNDLE', 'CURL_CA_BUNDLE']) add(readCerts(env[name]));
  return [...certs];
}

// Writes the two files programs are pointed at:
//   ca.pem         the ephemeral CA (plus whatever NODE_EXTRA_CA_CERTS held)
//   ca-bundle.pem  everything already trusted, plus the ephemeral CA
// Only public certificates are written. The CA's private key stays in memory.
function writeCaFiles(caCertPem, { env = process.env, roots = trustedRoots(env) } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'blabbermouth-'));
  fs.chmodSync(dir, 0o700);
  const caPath = path.join(dir, 'ca.pem');
  const bundlePath = path.join(dir, 'ca-bundle.pem');
  const extra = readCerts(env.NODE_EXTRA_CA_CERTS);
  fs.writeFileSync(caPath, [caCertPem.trim(), ...extra].join('\n') + '\n', { mode: 0o600 });
  fs.writeFileSync(bundlePath, [...roots, caCertPem.trim()].join('\n') + '\n', { mode: 0o600 });
  return {
    dir,
    caPath,
    bundlePath,
    cleanup() {
      try {
        fs.rmSync(dir, { recursive: true, force: true });
      } catch {
        /* best effort */
      }
    },
  };
}

// Every variable a common tool reads its proxy from. Tool-specific ones win
// over HTTPS_PROXY in those tools, so a proxy already set in one of them (a
// corporate one, say) would carry the traffic straight past us.
const PROXY_VARIABLES = [
  'HTTP_PROXY', 'http_proxy', 'HTTPS_PROXY', 'https_proxy', 'ALL_PROXY', 'all_proxy',
  'npm_config_proxy', 'npm_config_https_proxy', // npm (and over ~/.npmrc)
  'YARN_HTTP_PROXY', 'YARN_HTTPS_PROXY', // Yarn 2+
  'GLOBAL_AGENT_HTTP_PROXY', 'GLOBAL_AGENT_HTTPS_PROXY', // global-agent (Electron, some CLIs)
];
const NO_PROXY_VARIABLES = ['NO_PROXY', 'no_proxy', 'npm_config_noproxy', 'GLOBAL_AGENT_NO_PROXY'];
const LOCAL_ONLY = 'localhost,127.0.0.1,::1';

function buildChildEnv(baseEnv, { proxyUrl, caPath, bundlePath, intercept = true }) {
  const env = { ...baseEnv };

  for (const name of PROXY_VARIABLES) env[name] = proxyUrl;
  // Local traffic is not "phoning home" and proxying it only risks breakage.
  for (const name of NO_PROXY_VARIABLES) env[name] = LOCAL_ONLY;
  env.NODE_USE_ENV_PROXY = '1'; // Node 22.21+/24: make fetch() and http(s) honour the variables above

  if (intercept) {
    // Added to the default roots by the runtime:
    env.NODE_EXTRA_CA_CERTS = caPath; // Node.js, Bun
    env.DENO_CERT = caPath; // Deno
    // Replace the default roots, so they get the full bundle:
    for (const name of [
      'SSL_CERT_FILE', // OpenSSL: Python, Ruby, curl, Rust (rustls-native-certs), uv, Go on Linux
      'REQUESTS_CA_BUNDLE', // Python requests
      'CURL_CA_BUNDLE', // curl
      'GIT_SSL_CAINFO', // git
      'PIP_CERT', // pip
      'AWS_CA_BUNDLE', // AWS CLI and SDKs
      'CARGO_HTTP_CAINFO', // cargo
      'CODEX_CA_CERTIFICATE', // OpenAI Codex CLI
      'GRPC_DEFAULT_SSL_ROOTS_FILE_PATH', // gRPC core
      'CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE', // gcloud
      'BUNDLE_SSL_CA_CERT', // Bundler
      'HEX_CACERTS_PATH', // Elixir Hex
      'HTTPLIB2_CA_CERTS', // Python httplib2
      'npm_config_cafile', // npm, over a cafile in ~/.npmrc that would not include our CA
      'NIX_SSL_CERT_FILE', // Nix-built programs
    ]) {
      env[name] = bundlePath;
    }
  }

  env.BLABBERMOUTH = '1';
  env.BLABBERMOUTH_PROXY = proxyUrl;
  if (intercept) env.BLABBERMOUTH_CA = caPath;
  return env;
}

module.exports = { trustedRoots, writeCaFiles, buildChildEnv, readCerts, PROXY_VARIABLES, NO_PROXY_VARIABLES };
