# blabbermouth

**See everything a command sends to the internet, and catch it leaking your
email, your keys or your device ID.**

```bash
blabbermouth -- claude
blabbermouth -- npm install
blabbermouth --redact -- <any command>
```

![blabbermouth watching a deliberately leaky tool](docs/demo.svg)

It runs your command with its traffic routed through a local proxy, decrypts
HTTPS with a certificate authority that exists only for that run, and looks in
every outgoing request for things that are yours:

- your git email and name, OS username, hostname, home directory
- your hardware UUID, serial number and MAC addresses
- the secrets in your environment, your `.env` files, `~/.npmrc`, `~/.netrc`,
  `~/.git-credentials` and `~/.aws/credentials`
- anything shaped like a credential (GitHub, AWS, OpenAI, Anthropic, Slack,
  Stripe, npm, Hugging Face tokens, private keys, JWTs)

It finds them plain and, for most, base64-encoded. Your email, username,
hostname and device IDs are also found hashed with md5, sha1 or sha256. It
tells you which host received them, in which header or JSON field, and which
subprocess sent them (`curl ← zsh ← claude`).

Zero dependencies. Node 20 or newer. Written for macOS and Linux. Used by hand
only on macOS so far; on Linux its test suite and demo pass (see
[what has been tested](#what-has-actually-been-tested)).

## Install

```bash
npm install -g blabbermouth      # or, without installing: npx blabbermouth -- <command>
```

> Until the first release is on npm, clone this repository and use
> `node bin/blabbermouth.js` wherever this page says `blabbermouth`.

## Try it without sending anything anywhere

```bash
blabbermouth demo
```

This watches `acme`, a pretend command-line tool that does what plenty of real
ones do: checks for updates, sends telemetry with a "hashed, anonymous"
machine ID, uploads a crash report, calls an LLM with a config file pasted
into the prompt, and shells out to `curl` with your email in the User-Agent.
Every hostname it contacts is answered by a server on 127.0.0.1, so nothing
leaves your machine. The report is real, though: it is your own email and
your own hardware ID that get caught. The picture above is that demo.

## A real run: Claude Code

One run of Claude Code 2.1.325 on one Mac, November 2026:

```
$ blabbermouth -- claude -p "Reply with exactly one word: pong" --model claude-haiku-5-5
pong

  CHATTY  talked to 1 telemetry endpoint
  37 requests to 3 hosts  ·  ↑ 924 kB sent  ·  ↓ 2.4 MB received

  IN PROMPTS  personal data inside what was sent to an LLM API
      your git email, your OS username, your home directory path → api.anthropic.com

  CREDENTIALS  secrets used the way secrets are meant to be used
      Anthropic OAuth token sk-ant-…  → api.anthropic.com, mcp-proxy.anthropic.com  header authorization  only there

  HOSTS
      api.anthropic.com                   LLM API           12 reqs  ↑  790 kB  ↓   62 kB
      http-intake.logs.us5.datadoghq.com  telemetry           1 req  ↑  115 kB  ↓   326 B   ids: hostname, session_id
      mcp-proxy.anthropic.com                               24 reqs  ↑   19 kB  ↓  2.3 MB
```

What that does and does not show:

- The email was in the prompt itself (`$.messages[].content[].text`), so the
  model can see it. With `--redact` the same command still answered `pong`,
  and the report marked the email as redacted before sending.
- Nothing personal was found in the Datadog request. `ids:` lists the names of
  identifier-like fields that were present, not their values.
- The `mcp-proxy` traffic comes from connectors enabled on that account.
  Request counts varied between runs (36, 37 and 44).
- This is not a reproduction of
  [anthropics/claude-code#107757](https://github.com/anthropics/claude-code/issues/107757),
  where an email address was reported in the `User-Agent` of web requests.
  Checking that means letting an agent send a real address to third-party
  sites, which was not done. The demo simulates that leak instead, and it is
  the kind of thing `--redact` and `--block` are for.

## What the report tells you

| Section | Meaning |
| --- | --- |
| **BLABBED** | Personal data or secrets that went somewhere they have no business going, including a secret sent to a server it does not belong to. |
| **ALSO REVEALED** | Hostname and device identifiers, raw or hashed. |
| **MINOR** | Username and home directory path. |
| **IN PROMPTS** | Personal data inside the body of a request to an LLM API. |
| **CREDENTIALS** | Secrets sent as secrets (an auth header, a token field) and where each one went: `only there` means a server it belongs to, `owner unknown` means that could not be checked. |
| **HOSTS** | Every destination, what kind it is, how much it was sent, and the identifier-like fields it received. |
| **NOT INSPECTED** | Connections that could not be decrypted, and why. |

The verdict at the top is one of `SILENT`, `TIGHT-LIPPED`, `UNSEEN`
(connected, but nothing could be decrypted), `CHATTY` (telemetry, a hostname
or device identifier, or one credential of unknown owner sent to more than
one site) and `BLABBERMOUTH`. Personal data in prompts, small details such as
your home directory path, and leaks that were stopped do not raise it; after
`TIGHT-LIPPED` the sentence mentions them, and the sections below always do.

## Stopping leaks, not just watching them

| Flag | Effect |
| --- | --- |
| `--redact` | Replaces your email, name, hostname, device IDs and anything given with `--watch` before the request leaves: in the URL, in headers, and in bodies, including gzip, deflate, brotli and zstd ones. It finds them however they are spelled: percent-encoded in full or in part, with `+` for a space, as JSON escapes, and device IDs with or without separators. Hashed and base64 forms cannot be rewritten and are reported as still sent. Usernames and paths are left alone, because rewriting them would break the tool. |
| `--block` | Answers `403` instead of forwarding a request that would leak your email, name, hostname, a device ID or a secret. A secret in an auth header or token field is stopped when [blabbermouth knows where it belongs](#where-a-secret-belongs) and the request goes elsewhere; one whose owner is unknown is let through and reported. It does not block personal data inside an LLM prompt (use `--redact` for that), nor usernames and paths. |
| `--allow`, `--deny` | Host allow and deny lists (`api.example.com`, `*.example.com`). |
| `--trust <hosts>` | Secrets may be sent to these hosts: a gateway, proxy or mirror you use. |
| `--watch <text>` | Also watch for a string of your choosing, such as a project code name. |
| `--fail-on-leak` | Exit with status 3 if anything leaked. |

### Where a secret belongs

A field called `token` says nothing about who is reading it, so the report
goes by the destination. A secret has a known home when there is evidence for
one:

- the host it is filed under in `~/.npmrc`, `~/.netrc` or `~/.git-credentials`,
  AWS for `~/.aws/credentials`, or the host in a URL such as `DATABASE_URL` in
  your environment;
- a format only one service uses: GitHub, Anthropic, AWS access key IDs, Slack,
  Google, npm, Stripe, Hugging Face, and OpenAI and OpenRouter keys with their
  own prefix;
- a variable that points that service somewhere else, such as
  `ANTHROPIC_BASE_URL`, `AWS_ENDPOINT_URL` or `GH_HOST`, in the environment you
  start blabbermouth from. Files in the project are not evidence, since someone
  else may have written them.

Anywhere else, it is a leak. Machines on your local network are not judged,
and `--trust` covers the rest. Everything without such evidence (most custom
API keys, GitLab tokens, plain `sk-` keys, JWTs) is `owner unknown`.

In CI, to keep a build from quietly growing a telemetry habit:

```bash
blabbermouth --quiet --fail-on-leak -- ./build.sh
```

## Other ways to look

```bash
blabbermouth --live -- <command>     # one line per request, as it happens
blabbermouth --ui -- <command>       # live dashboard on 127.0.0.1
blabbermouth --html report.html --har run.har --json run.json -- <command>
blabbermouth last                    # the previous report again
blabbermouth dashboard               # saved reports in the browser: open, delete
blabbermouth runs                    # the same list in the terminal
blabbermouth delete <number> | all   # delete saved reports (asks first)
blabbermouth tripwires               # what is being watched for (values masked)
blabbermouth proxy                   # only the proxy, for programs you start yourself
```

![The dashboard: the answer as a headline beside a computer with a face that is blurting it out, then how much of what got out, which servers got it and what to do next](docs/dashboard.png)

Under the answer, the overview draws **where it went**: your computer in the
middle, every server around it, each line as thick as what was sent and
coloured by the worst thing in it, with a wall across the ones that were
stopped. Choose a server to open it. Below that, **when it went**: one dot
per message, one row per server. Both are drawn by the page itself, with
nothing loaded from the internet.

## Behind a proxy

On a network where the only way out is an HTTP proxy (most corporate
networks, many CI runners and sandboxes), blabbermouth goes out through it.
It takes the proxy from `HTTPS_PROXY`, `HTTP_PROXY` or `ALL_PROXY` in the
environment you start it from, honours `NO_PROXY`, and says so in the first
line: `(… tripwires armed; out through http://proxy.corp:3128)`.

```bash
blabbermouth --upstream-proxy http://user:pass@proxy.corp:3128 -- <command>   # name it yourself
blabbermouth --no-upstream-proxy -- <command>                                 # ignore the variables
```

Inside the watched command, every proxy setting that would let it go around
blabbermouth points at blabbermouth instead: the standard variables, and
npm's, Yarn's and `global-agent`'s own, which those tools prefer over them
(and npm over `~/.npmrc`). When a request cannot reach its server, the report
lists it under a warning with the reason, such as what the upstream proxy
answered.

If the network also inspects TLS, point `NODE_EXTRA_CA_CERTS` or
`SSL_CERT_FILE` at its CA before starting blabbermouth, as you would for any
other tool; the report suggests this when a certificate is not trusted.

## How it works

1. A proxy starts on 127.0.0.1 and a certificate authority is generated in
   memory. Its private key is never written to disk, and nothing is added to
   any trust store.
2. Your command is started with `HTTPS_PROXY`, `NODE_EXTRA_CA_CERTS`,
   `SSL_CERT_FILE` and some two dozen similar variables pointing at them.
   Those are the ones read by Node.js, Bun, Deno, Python, Ruby, Rust, curl,
   git and most tools built on them. Nothing outside that one process tree is
   changed.
3. Each request is decrypted, scanned and re-sent to the real server over a
   normally verified TLS connection. HTTP/1.1, HTTP/2 (including gRPC
   trailers) and WebSocket are handled. Anything else is tunnelled untouched.
4. The owner of each connection is looked up by source port (`netstat`, `ss`
   or `lsof`) and traced up the process tree.
5. What is kept is one line per request: destination, size, and what was
   found. Never header values, never bodies. Paths and the command line are
   masked before they are printed or saved.

blabbermouth makes no network requests of its own; it only forwards the
command's, through your upstream proxy when there is one. See [SECURITY.md](SECURITY.md)
for the threat model.

## What has actually been tested

On one machine (macOS 26.6, Apple silicon, Node 24.6), last run after the
hardening described below:

| Program | Result |
| --- | --- |
| curl 8.7 (HTTP/2 and HTTP/1.1) | decrypted |
| Node.js `fetch` and `https` | decrypted |
| Homebrew Python 3.13 `urllib` | decrypted |
| git (`ls-remote` over HTTPS) | decrypted |
| npm (`npm view`) | decrypted |
| Claude Code 2.1.326 (`claude -p`, non-interactive) | decrypted, with and without `--redact` |
| gh 2.89 (a Go program) | not decrypted: destination and size only |
| Apple's system Python 3.9 `urllib` | refuses the certificate: fails once, then is tunnelled |

The test suite and the demo also pass on GitHub's runners: Ubuntu with Node 20,
22 and 24, and macOS with Node 20, 22 and 24. On Node 22 a watched Node program may print
Node's own `EnvHttpProxyAgent is experimental` warning.

On Linux (Ubuntu in a container whose only way out is an HTTP proxy, Node
22.23 and 24.22), going out through that proxy:

| Program | Result |
| --- | --- |
| curl 8.5 (HTTP/2, HTTP/1.1 and plain HTTP) | decrypted |
| Node.js 22 and 24 `fetch` and `https` | decrypted |
| Python 3.13 `urllib` | decrypted |
| git 2.43 (`ls-remote` over HTTPS) | decrypted |
| npm 10.9 (`npm view`, `npm install`) | decrypted |
| pip 24.0 (`pip download`) | decrypted |
| gh 2.89 (a Go program, which on Linux reads `SSL_CERT_FILE`) | decrypted |
| Bun 1.4 `fetch` | decrypted |

Not yet tested: Windows, interactive (full-screen) agent sessions, uv,
cargo, Deno, Codex, Gemini CLI, Cursor. Reports of what works and what does
not are very welcome.

## How hard it has been pushed

A tool that sits in the middle of an agent's traffic for hours has to stay
up, stay small and stay out of the way. Before the first release it was put
through three things, all in the repository and all offline:

- **A stress run** ([`scripts/stress.js`](scripts/stress.js)) pushes
  154,251 requests through the proxy: keep-alive GETs, 400 kB LLM-style
  POSTs with streamed answers, HTTP/2 with 50 concurrent streams, requests
  cancelled mid-flight, WebSocket messages, opaque tunnels, connection bursts
  and 15,000 distinct hosts. Result: 0 failed, no uncaught errors, 15 open
  file descriptors before and after, and a proxy heap of 5.6 MB at the start
  and 17.6 MB at the end. Small requests run at about 15,000 per second over
  HTTP/1.1 and 16,000 over HTTP/2 on a laptop.
- **A fuzz test** ([`test/fuzz.test.js`](test/fuzz.test.js)) sends random
  bytes, mangled requests, nonsense `CONNECT` targets, damaged TLS
  handshakes, invalid HTTP/2 frames and half-finished requests, then checks
  that nothing crashed, every exchange finished and no socket was left open.
  The last long run was 20,000 cases.
- **Hostile input for the scanner**: deeply nested and very wide JSON, a
  64 MB gzip bomb, megabyte-long keys and query strings, text built to make
  pattern matching backtrack. Every case finishes in well under a second.

These found a crash, a 19-second freeze, and several ways to leak sockets and
memory; [CHANGELOG.md](CHANGELOG.md) lists them with their fixes. What is
held in memory is capped (see [SECURITY.md](SECURITY.md#design-decisions-that-matter)),
and if something unexpected does go wrong while handling a request, that
request fails, the report counts it, and the run carries on.

## Limits

- **It only sees programs that honour proxy environment variables.** A
  program that ignores them is invisible, and the report cannot tell you it
  was there. Java and most GUI apps are in this group.
- **Go programs on macOS and anything with pinned certificates cannot be
  decrypted.** Go on macOS verifies through the keychain and ignores
  `SSL_CERT_FILE`. These are detected and tunnelled; you get destinations and
  sizes.
- **A program that refuses the certificate fails the first time.** The report
  says so plainly, the program and host are remembered, and from then on that
  pair is tunnelled. `blabbermouth forget` resets this.
- **Salted hashes cannot be recognised.** A tool that hashes your machine ID
  with a random salt is sending an identifier this cannot attribute.
- **A secret of unknown owner can be sent to the wrong server without being
  called a leak**, if it is in an auth header or a field named like one. It is
  listed as `owner unknown`, and `--block` and `--fail-on-leak` let it pass.
  `--allow` is the way to limit where anything can go.
- **Big clouds count as one place.** An AWS credential sent to any
  `amazonaws.com` host is taken to be at home, including one that another
  customer runs.
- **Encodings are undone once.** A value in base64 twice, percent-encoded twice
  (`%2540` for `@`), or encrypted, is not seen: it is neither reported nor
  redacted.
- **Only HTTP proxies are chained to.** A SOCKS upstream proxy, or one that
  wants NTLM or Kerberos rather than a user name and password in its URL, is
  not supported (see [Behind a proxy](#behind-a-proxy)).
- **Node.js programs need a recent Node** (22.21 or newer, or 24) for their
  built-in `fetch` and `https` to use a proxy at all. On older versions they
  connect directly and are not seen.
- **Redaction needs the whole request body first**, so streaming RPCs and
  bodies over 32 MB are forwarded as they are and reported. Only the first
  2 MB of a body is searched.
- **Very long sessions keep the most recent 10,000 requests in detail.** The
  totals, leaks and hosts in the report still count every request.

## How is this different from …

- **mitmproxy, HTTP Toolkit, Proxyman.** General-purpose inspection tools, and
  better ones for reading traffic. They install a long-lived CA and show you
  everything; this uses a throwaway CA for one command, and answers one
  question: did anything of mine get out.
- **Little Snitch, LuLu, OpenSnitch.** They see every program, including the
  ones this misses, but only where connections go, not what is in them.
- **Secret scanners.** They scan what you commit. This scans what your tools
  send.

## Development

```bash
npm test                               # offline, about ten seconds
BLAB_FUZZ_CASES=20000 node --test test/fuzz.test.js   # a longer fuzz run
node --expose-gc scripts/stress.js --scale 5          # the stress run above
node bin/blabbermouth.js demo
```

The source is plain JavaScript with no build step and no dependencies:
[`src/proxy.js`](src/proxy.js) is the proxy, [`src/ca.js`](src/ca.js) mints
the certificates, [`src/tripwires.js`](src/tripwires.js) and
[`src/scan.js`](src/scan.js) decide what counts as yours and where it was
found.

## License

MIT, © 2026 Darshan
