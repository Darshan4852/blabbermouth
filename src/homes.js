'use strict';
// Where does a secret belong?
//
// A key in an Authorization header is only "used the way keys are meant to be
// used" if the server on the other end is the one the key is for. A secret
// gets homes when there is real evidence of who issued it: the host it is
// filed under in a credential file, or a prefix only one service uses.
// Without evidence it has none, and nothing is concluded from where it goes.

const net = require('node:net');
const { categorize, site } = require('./hosts');
const { findTokens } = require('./tokens');

// Domains where anyone can get a subdomain. Two hosts under one of these have
// nothing to do with each other.
const SHARED = new Set([
  'amazonaws.com', 'amazonaws.com.cn', 'on.aws', 'awsapprunner.com', 'cloudfront.net', 'elasticbeanstalk.com',
  'azure.com', 'azurewebsites.net', 'azurefd.net', 'azureedge.net', 'azurecontainerapps.io', 'azurestaticapps.net',
  'windows.net', 'visualstudio.com', 'googleapis.com', 'appspot.com', 'run.app', 'cloudfunctions.net', 'web.app',
  'firebaseapp.com', 'firebaseio.com', 'pkg.dev', 'googleusercontent.com', 'github.io', 'githubpreview.dev', 'gitlab.io', 'vercel.app',
  'netlify.app', 'pages.dev', 'workers.dev', 'r2.dev', 'cloudflarestorage.com', 'trycloudflare.com', 'herokuapp.com', 'fly.dev', 'fly.io',
  'onrender.com', 'railway.app', 'deno.dev', 'deno.net', 'supabase.co', 'neon.tech', 'ngrok.io', 'ngrok.app', 'ngrok.dev', 'ngrok-free.app',
  'ngrok-free.dev', 'loca.lt', 'serveo.net', 'hf.space', 'repl.co', 'replit.app', 'replit.dev', 'glitch.me', 'surge.sh',
  'jfrog.io', 'myjfrog.com', 'atlassian.net', 'cloudsmith.io', 'gitpod.io', 'app.github.dev', 'github.dev', 'ghe.com', 'onmicrosoft.com',
  'digitaloceanspaces.com', 'ondigitalocean.app', 'backblazeb2.com', 'duckdns.org', 'ddns.net', 'myftp.org', 'nip.io', 'sslip.io',
]);

// Which hosts a credential of a known format is for. `env` names the
// variables by which a person points that service's tools somewhere else.
const SERVICES = {
  github: {
    homes: ['github.com', 'githubusercontent.com', 'githubcopilot.com', 'ghcr.io', 'ghe.com', 'models.github.ai', 'models.inference.ai.azure.com'],
    env: /^(GH|GITHUB)_/,
  },
  anthropic: { homes: ['anthropic.com', 'claude.ai', 'claude.com'], env: /^(ANTHROPIC|CLAUDE)_/ },
  openai: { homes: ['openai.com', 'chatgpt.com'], env: /^OPENAI_/ },
  openrouter: { homes: ['openrouter.ai'], env: /^OPENROUTER_/ },
  aws: { homes: ['amazonaws.com', 'amazonaws.com.cn', 'api.aws', 'on.aws'], env: /^AWS_/ },
  slack: { homes: ['slack.com', 'slack-gov.com'], env: /^SLACK_/ },
  google: { homes: ['googleapis.com', 'google.com', 'youtube.com', 'firebaseio.com', 'pkg.dev', 'gcr.io'], env: /^(GOOGLE|GEMINI)_/ },
  npm: { homes: ['npmjs.org', 'npmjs.com', 'yarnpkg.com'], env: /^(NPM|YARN)_/i },
  stripe: { homes: ['stripe.com'], env: /^STRIPE_/ },
  huggingface: { homes: ['huggingface.co', 'hf.co', 'endpoints.huggingface.cloud'], env: /^(HF|HUGGINGFACE)_/ },
};

// GitLab tokens are left out on purpose: the same prefix is used by every
// self-hosted GitLab. So is a plain "sk-", which dozens of services use.
function serviceOf(type, value) {
  switch (type) {
    case 'GitHub token': return 'github';
    case 'Anthropic API key':
    case 'Anthropic OAuth token': return 'anthropic';
    case 'OpenAI API key':
      if (/^sk-(proj|svcacct|admin)-/.test(value)) return 'openai';
      return value.startsWith('sk-or-') ? 'openrouter' : null;
    case 'AWS access key ID': return 'aws';
    case 'Slack token': return 'slack';
    case 'Google API key': return 'google';
    case 'npm token': return 'npm';
    case 'Stripe secret key': return 'stripe';
    case 'Hugging Face token': return 'huggingface';
    default: return null;
  }
}

// The service a whole value belongs to, judged by its shape alone.
function serviceOfValue(value) {
  if (/^ya29\.[\w.-]{20,}$/.test(value)) return 'google'; // Google access token
  const [token] = findTokens(value, 1);
  return token && token.start === 0 && token.end === value.length ? serviceOf(token.type, value) : null;
}

function cleanHost(host) {
  return String(host || '').toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
}

function belongs(host, homes) {
  const h = cleanHost(host);
  if (!h) return false;
  for (const raw of homes) {
    const home = cleanHost(raw);
    if (!home) continue;
    if (h === home) return true;
    if (net.isIP(home) || !home.includes('.')) continue;
    if (h.endsWith(`.${home}`)) return true;
    // git.example.com and api.example.com are run by the same people, unless
    // example.com rents out its subdomains. A very short name under a country
    // domain (id.au, me.uk) is probably a suffix and not somebody's domain.
    const parent = site(home);
    if (SHARED.has(parent) || /^[^.]{1,3}\.[a-z]{2}$/.test(parent)) continue;
    if (site(h) === parent) return true;
  }
  return false;
}

// Hosts a person has pointed a service at, such as ANTHROPIC_BASE_URL. Read
// from the environment blabbermouth was started with, never from files in the
// project: those may come from someone else.
function configuredHomes(env = {}) {
  const out = {};
  for (const [name, value] of Object.entries(env)) {
    if (!value || !/(HOST|URL|URI|ENDPOINT|BASE|REGISTRY|SERVER)$|^AWS_ENDPOINT_URL_/i.test(name)) continue;
    for (const [service, { env: prefix }] of Object.entries(SERVICES)) {
      if (!prefix.test(name)) continue;
      let host = '';
      try {
        host = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(value) ? value : `https://${value}`).hostname;
      } catch {
        continue;
      }
      if (!host || categorize(host) === 'telemetry') continue;
      (out[service] = out[service] || []).push(cleanHost(host));
    }
  }
  return out;
}

class Homes {
  // trust: hosts (or *.example.com) the user says any secret may be sent to.
  constructor({ configured = {}, trust = [] } = {}) {
    this.configured = configured;
    this.trust = (trust || []).map((t) => cleanHost(t)).filter(Boolean);
  }

  _ofService(service) {
    return service ? [...SERVICES[service].homes, ...(this.configured[service] || [])] : [];
  }

  // All the homes a watched secret has, or null when nothing is known.
  ofWire(wire) {
    const homes = [...(wire.homes || []), ...this._ofService(serviceOfValue(wire.value || ''))];
    // Keys in ~/.aws/credentials have no shape of their own, but they follow
    // AWS_ENDPOINT_URL (MinIO, R2 and others) like any AWS credential.
    if (homes.includes('amazonaws.com')) homes.push(...this._ofService('aws'));
    return homes.length ? [...new Set(homes)] : null;
  }

  ofToken(type, value) {
    const homes = this._ofService(serviceOf(type, value));
    return homes.length ? homes : null;
  }

  // 'home'     the secret belongs there (or stays on this network, or is trusted)
  // 'away'     it belongs somewhere else
  // 'unknown'  nothing is known about where it belongs
  judge(homes, host, category) {
    const h = cleanHost(host);
    if (category === 'local') return 'home';
    for (const t of this.trust) {
      if (t.startsWith('*.') ? h.endsWith(t.slice(1)) : h === t) return 'home';
    }
    if (!homes) return 'unknown';
    return belongs(h, homes) ? 'home' : 'away';
  }
}

module.exports = { Homes, belongs, configuredHomes, serviceOfValue };
