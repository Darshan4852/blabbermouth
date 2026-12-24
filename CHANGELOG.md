# Changelog

## Unreleased

Found by using it for real on Linux behind an HTTP proxy, and fixed:

- **Behind a proxy, every request failed.** The watched command's
  `HTTPS_PROXY` was pointed at blabbermouth, which then tried to reach
  servers directly; on a network where the only way out is a proxy, each
  request got a `502` and the report still said `TIGHT-LIPPED`. blabbermouth
  now goes out through the proxy in `HTTPS_PROXY`, `HTTP_PROXY` or
  `ALL_PROXY`, honours `NO_PROXY`, sends a password in the proxy URL, and
  says which proxy it uses. `--upstream-proxy <url>` names one,
  `--no-upstream-proxy` ignores the variables.
- **npm could go around blabbermouth.** With `npm_config_https_proxy` (or
  `https-proxy` in `~/.npmrc`) set, npm used that proxy instead and the run
  came out `SILENT`. npm's, Yarn's and `global-agent`'s own proxy and
  no-proxy variables are now pointed at blabbermouth as well, and
  `npm_config_cafile` at its bundle.
- **A failed request did not say why.** The report now lists servers that
  could not be reached, with the reason (what the upstream proxy answered,
  `ENOTFOUND`, a certificate error), and suggests what to try. So do the
  dashboard's notes and `--live`, and the verdict line counts them.
- `--port` with a port in use printed a stack trace; it now says the port is
  taken.
- **Options after a subcommand ran a different program.** `blabbermouth last
  --html report.html`, as the help shows it, ran the system's own `last`
  command under watch instead of writing the report; so did `proxy --port`
  and `delete 2 --yes`. Subcommands now read the options that follow them.

Added:

- **A graph of where it went.** The report's overview now draws your
  computer in the middle and every server it talked to around it. A line is
  as thick as what was sent and coloured by the worst thing in it (leaked,
  identifies you, key, AI question, stopped); a stopped one ends at a wall.
  Choose a server to open its details. Past twelve servers the rest share
  one node.
- **A timeline of when it went.** One dot per message, one row per server.
- Both are drawn in SVG by the page itself, so the report still loads
  nothing from the internet. They follow the light and dark themes and lay
  out differently on a phone.

## 0.1.1

- Dashboard: notes (such as a program refusing to be listened to) no longer
  stack up at the top of every page. They sit behind a Notes button in the
  menu, with a dot while unread, and open in a panel on the right.
- One note per program instead of one per server, in the dashboard and in
  the terminal report.

## 0.1.0

First version.

- Run a command behind an intercepting proxy with an ephemeral CA
  (HTTP/1.1, HTTP/2, WebSocket; everything else tunnelled).
- Tripwires for identity, device identifiers and secrets, matched plain
  and mostly base64-encoded; email, username, hostname and device identifiers also as
  md5, sha1 and sha256 digests.
- Findings located by header, query parameter or JSON path, and attributed
  to the process that made the request.
- `--redact`, `--block`, `--allow`, `--deny`, `--trust`, `--watch`,
  `--fail-on-leak`.
- Terminal report, `--live`, `--ui` dashboard, `--json`, `--html`, `--har`.
- Dashboard with a page each for the overview, your data, the servers, what to
  do about it, every message, and the saved runs, to open and delete;
  `dashboard`, `runs` and `delete` commands.
- `demo`, `last`, `tripwires`, `forget` and `proxy` commands.

### Hardened before release

Found by a stress harness, a fuzz test and a review written for the purpose,
and fixed:

- A `CONNECT` to a port above 65535 crashed the proxy (and with it the
  watched command's network). Such targets are now refused with `400`.
- Scanning 256 kB of crafted text (`eyJ-eyJ-…`) froze the proxy for 19
  seconds, and masking a long query string for 7. Credential recognition and
  masking are now linear: under 45 ms on 2 MB.
- Upstream connections, HTTP/2 sessions and per-host certificates piled up
  over long sessions. Upstream connections now belong to the client
  connection they serve and close with it; certificates are an LRU of 256.
- A WebSocket whose client hung up while it was being identified, or that
  was half-closed, stayed open forever, as did its record.
- HTTP/2 client connections that sent an invalid frame, or went away after
  starting to talk, were never closed.
- Refused `CONNECT` and upgrade requests left the socket half-open.
- Silent HTTP/2 client connections are closed after 60 seconds with nothing
  in flight. (Node's own session timeout was tried first; it keeps closed
  sessions in memory until it fires, which the stress run caught.)
- An HTTP/2 client that connected and left without a request was taken for
  one that refuses the certificate.
- Memory is bounded: the report's totals are kept as requests finish, 10,000
  requests are kept in detail, 5,000 hosts are named, 400 secrets watched.
- A secret in an `Authorization` or `Cookie` header, or in a field named like
  `token` or `key`, was taken to be a credential in normal use whatever server
  it went to: `--block` let it pass, `--fail-on-leak` ignored it and the
  verdict stayed `TIGHT-LIPPED`. Secrets are now judged by destination. One
  whose owner is known is a leak anywhere else (`--trust` makes exceptions),
  one whose owner is not known says so in the report.
- A secret under a key such as `token` inside an LLM prompt was taken for a
  credential. It is a leak.
- The `TIGHT-LIPPED` line said "nothing personal" when personal data was in a
  prompt, a small detail went out or a leak was stopped. It now says which, and
  a blocked telemetry endpoint is no longer said to have been talked to.
- A key from `~/.aws/credentials` follows `AWS_ENDPOINT_URL` (MinIO, R2).
- An unexpected error now costs one connection, is counted in the report,
  and never ends the run.
- `--redact` only replaced a value written plainly or percent-encoded in
  full. `Jane+Doe`, `%4aane%20Doe`, `\u0040` in JSON and a MAC address without
  colons were reported but left as they were. Redaction now finds every
  spelling the scanner reads, and the same goes for the request paths kept in
  reports, which could show such a value (or a percent-encoded secret).
- A hardware UUID without its dashes, a `+` beside percent-encoding, and names
  outside Latin-1 in escaped JSON were not detected.
