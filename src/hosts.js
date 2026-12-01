'use strict';
// What kind of place is a request going to? Used to label the report and to
// tell "your email is in the prompt you sent your LLM provider" apart from
// "your email went to a telemetry endpoint".

const net = require('node:net');

// [category, exact hosts or ".suffix" entries]
const TABLE = [
  ['llm', [
    'api.anthropic.com', 'api.openai.com', 'chatgpt.com', 'generativelanguage.googleapis.com',
    'aiplatform.googleapis.com', 'cloudcode-pa.googleapis.com', 'api.githubcopilot.com', '.githubcopilot.com',
    '.openai.azure.com', '.cognitiveservices.azure.com', 'api.mistral.ai', 'api.groq.com', 'api.deepseek.com',
    'openrouter.ai', 'api.x.ai', 'api.together.xyz', 'api.fireworks.ai', 'api.cohere.com', 'api.cohere.ai',
    'api.perplexity.ai', 'api2.cursor.sh', '.cursor.sh', 'api.z.ai', 'dashscope.aliyuncs.com', 'api.moonshot.ai',
    'api.moonshot.cn', 'api.cerebras.ai', 'api.sambanova.ai', 'api.replicate.com', 'api-inference.huggingface.co',
    'router.huggingface.co', 'inference.ai.azure.com', 'models.inference.ai.azure.com', 'api.kilocode.ai',
    'api.novita.ai', 'api.hyperbolic.xyz', 'api.venice.ai', 'ampcode.com', 'opencode.ai', 'api.minimax.io',
  ]],
  ['telemetry', [
    'statsig.anthropic.com', 'api.statsig.com', 'statsigapi.net', '.statsigapi.net', 'featuregates.org',
    '.featuregates.org', 'prodregistryv2.org', 'featureassets.org', 'events.statsigapi.net',
    'sentry.io', '.sentry.io', '.ingest.sentry.io', '.ingest.us.sentry.io', '.ingest.de.sentry.io',
    'api.segment.io', 'cdn.segment.com', '.segment.io', '.segment.com',
    'posthog.com', '.posthog.com', 'api.mixpanel.com', '.mixpanel.com',
    'api.amplitude.com', 'api2.amplitude.com', '.amplitude.com',
    '.datadoghq.com', '.datadoghq.eu', '.ddog-gov.com',
    'www.google-analytics.com', 'google-analytics.com', 'analytics.google.com', 'ssl.google-analytics.com',
    '.applicationinsights.azure.com', 'dc.services.visualstudio.com', '.events.data.microsoft.com',
    'vortex.data.microsoft.com', 'mobile.events.data.microsoft.com',
    'notify.bugsnag.com', 'sessions.bugsnag.com', 'api.honeycomb.io', '.honeycomb.io',
    '.launchdarkly.com', 'cdn.growthbook.io', '.rudderstack.com', '.rudderlabs.com',
    'telemetry.nextjs.org', 'telemetry.astro.build', 'telemetry.nuxt.com', 'telemetry.vercel.com',
    'checkpoint.prisma.io', 'analytics.gatsbyjs.com', 'telemetry.gatsbyjs.com',
    '.newrelic.com', '.nr-data.net', '.logrocket.io', '.logrocket.com', '.fullstory.com', '.hotjar.com',
    '.intercom.io', '.customer.io', '.braze.com', '.heapanalytics.com', 'plausible.io', '.plausible.io',
    'static.cloudflareinsights.com', 'cloudflareinsights.com', '.influxdata.com', 'metrics.cocoapods.org',
    'api.wandb.ai', 'eu.i.posthog.com', 'us.i.posthog.com', 'app.posthog.com', '.i.posthog.com',
    'telemetry.elastic.co', 'telemetry.snowplow.io', '.snowplowanalytics.com', 'api.lightstep.com',
    'http-intake.logs.datadoghq.com', 'browser-intake-datadoghq.com', '.browser-intake-datadoghq.com',
    'flags.vercel.com', 'cli.codecov.io', 'telemetry.dagger.io', 'telemetry.buildkite.com', 'cli-telemetry.mintlify.com',
  ]],
  ['registry', [
    'registry.npmjs.org', 'registry.yarnpkg.com', 'registry.npmmirror.com', 'pypi.org', 'files.pythonhosted.org',
    'crates.io', 'static.crates.io', 'index.crates.io', 'rubygems.org', 'index.rubygems.org', 'proxy.golang.org',
    'sum.golang.org', 'repo.maven.apache.org', 'repo1.maven.org', 'plugins.gradle.org', 'registry-1.docker.io',
    'auth.docker.io', 'production.cloudflare.docker.com', '.docker.io', 'quay.io', 'ghcr.io', 'pkg-containers.githubusercontent.com',
    'formulae.brew.sh', 'nodejs.org', 'deno.land', 'jsr.io', 'npm.jsr.io', 'cdn.jsdelivr.net', 'unpkg.com', 'esm.sh',
    'conda.anaconda.org', 'repo.anaconda.com', 'download.pytorch.org', 'packagist.org', 'repo.packagist.org',
    'hex.pm', 'repo.hex.pm', 'pub.dev', 'cocoapods.org', 'cdn.cocoapods.org', 'api.nuget.org', 'www.nuget.org',
    'bun.sh', 'registry.bun.sh', 'dl.google.com', 'dl.k8s.io', 'releases.hashicorp.com', 'registry.terraform.io',
    'astral.sh', 'releases.astral.sh', 'mcr.microsoft.com',
  ]],
  ['code', [
    'github.com', 'api.github.com', 'codeload.github.com', 'raw.githubusercontent.com', 'objects.githubusercontent.com',
    '.githubusercontent.com', 'uploads.github.com', 'gist.github.com', 'gitlab.com', '.gitlab.com', 'bitbucket.org',
    'api.bitbucket.org', 'huggingface.co', 'cdn-lfs.huggingface.co', '.hf.co', 'dev.azure.com', 'codeberg.org',
    'sourcegraph.com', 'git.sr.ht',
  ]],
  ['auth', [
    'console.anthropic.com', 'claude.ai', 'platform.claude.com', 'auth.openai.com', 'accounts.google.com',
    'oauth2.googleapis.com', 'www.googleapis.com', 'login.microsoftonline.com', 'login.live.com', 'auth0.com',
    '.auth0.com', '.okta.com', 'sts.amazonaws.com', '.sts.amazonaws.com', 'securetoken.googleapis.com',
    'identitytoolkit.googleapis.com', 'api.workos.com', 'clerk.com', '.clerk.accounts.dev',
  ]],
];

const EXACT = new Map();
const SUFFIXES = [];
for (const [category, hosts] of TABLE) {
  for (const host of hosts) {
    if (host.startsWith('.')) SUFFIXES.push([host, category]);
    else EXACT.set(host, category);
  }
}
SUFFIXES.sort((a, b) => b[0].length - a[0].length);

const TELEMETRY_LABEL = /^(telemetry|analytics|metrics|stats|statsig|tracking|track|tracker|events|collector|collect|intake|ingest|beacon|sentry|bugsnag|rum|usage|insights|otel|otlp|logs|logging|crash|crashes|crashlytics|diagnostics|experiments|flags)$/;
const LLM_BEDROCK = /^bedrock(-runtime)?[.-].*\.amazonaws\.com$/;

function isLocalHost(host) {
  const h = host.toLowerCase();
  if (h === 'localhost' || h.endsWith('.localhost') || h === '::1' || h === '0.0.0.0') return true;
  if (net.isIPv4(h)) {
    const [a, b] = h.split('.').map(Number);
    return a === 127 || a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254);
  }
  if (net.isIPv6(h)) return h.startsWith('fe80:') || h.startsWith('fc') || h.startsWith('fd');
  return h.endsWith('.local') || h.endsWith('.internal') || h.endsWith('.lan');
}

function categorize(host) {
  const h = String(host || '').toLowerCase().replace(/\.$/, '');
  if (!h) return 'other';
  if (isLocalHost(h)) return 'local';
  const exact = EXACT.get(h);
  if (exact) return exact;
  for (const [suffix, category] of SUFFIXES) {
    if (h.endsWith(suffix) || h === suffix.slice(1)) return category;
  }
  if (LLM_BEDROCK.test(h)) return 'llm';
  // Subdomains such as "telemetry.example.com" or "metrics-api.example.com".
  for (const label of h.split('.').slice(0, -2)) {
    for (const part of label.split('-')) {
      if (TELEMETRY_LABEL.test(part)) return 'telemetry';
    }
  }
  return 'other';
}

// Approximate registrable domain (eTLD+1) without shipping the public suffix
// list: good enough to group "api.github.com" with "uploads.github.com".
const TWO_PART_SUFFIX = /\.(co|com|org|net|gov|edu|ac|or|ne|go)\.[a-z]{2}$/;
function site(host) {
  const h = String(host || '').toLowerCase().replace(/\.$/, '');
  if (net.isIP(h)) return h;
  const labels = h.split('.');
  if (labels.length <= 2) return h;
  return labels.slice(TWO_PART_SUFFIX.test(h) ? -3 : -2).join('.');
}

const CATEGORY_LABEL = {
  llm: 'LLM API',
  telemetry: 'telemetry',
  registry: 'package registry',
  code: 'code hosting',
  auth: 'sign-in',
  local: 'local network',
  other: '',
};

module.exports = { categorize, site, isLocalHost, CATEGORY_LABEL };
