# Launch kit

Notes for publishing blabbermouth. Not part of the npm package.

## Before you post anything

Do these in order. The first two can change what the README is allowed to say.

1. **Push to GitHub and watch CI.** The workflow in `.github/workflows/test.yml`
   runs the tests on Ubuntu and macOS with Node 20, 22 and 24. Ubuntu passes on
   all three and macOS on Node 22 and 24. If another one fails, fix that
   first, then update "What has actually been tested" in the README.
2. **Run it on the tools you use every day** and add them to that table,
   with what happened. A table with fifteen honest rows is the most
   persuasive thing on the page. In particular, run an interactive agent
   session (`blabbermouth -- claude`, no `-p`): the README leads with that
   command, and so far only the non-interactive form has been run.
3. **Publish to npm.** First add `author`, `repository`, `homepage` and
   `bugs` to `package.json` (they are missing because the repository does not
   exist yet; without `repository` the pictures in the README will not show
   on npmjs.com). Then `npm publish`. The name `blabbermouth` was free on npm,
   PyPI and Homebrew on 16 November 2026; check again right before you do.
   Afterwards delete the "Until the first release is on npm" note from the
   README.
4. **Repository settings**: description "See everything a command sends to the
   internet", topics `privacy`, `telemetry`, `proxy`, `cli`, `security`,
   `ai-agents`, and enable private vulnerability reporting (SECURITY.md
   points people to it).
5. **Record a short terminal capture** of `blabbermouth demo` if you want a
   GIF. `docs/demo.svg` is generated from real output and can be regenerated:

   ```bash
   FORCE_COLOR=1 node bin/blabbermouth.js demo 2>&1 | node scripts/terminal-svg.js > docs/demo.svg
   ```

   (Trim the intro and outro paragraphs first; the committed picture starts at
   the command.)

## What to be ready for

People will ask these within the first hour. The answers are in the README
and SECURITY.md; have them in your head.

- *"Why would I let a random tool intercept my TLS?"* The CA lives in memory
  for one run, nothing is installed in a trust store, there are no
  dependencies, and it makes no network requests of its own.
- *"mitmproxy already does this."* It does more. This does one thing with no
  setup: tells you whether anything of yours got out, and where.
- *"It can't see programs that ignore the proxy."* Correct, and the README
  says so. It is not a sandbox.
- *"Did you reproduce the Claude Code email leak?"* No. The README says what
  was measured (the email is in the prompt) and what was not (the
  User-Agent behaviour).
- *"Was this written by an AI?"* Yes, with Claude Code. Say so up front; it is
  in the drafts below. Projects that hide it get a worse reception than
  projects that state it.

## Show HN

Title (keep it plain; Hacker News strips hype anyway):

> Show HN: Blabbermouth – see what any command sends to the internet

Text:

> After the Claude Code email thread I wanted a way to answer one question
> about any command-line tool: did anything of mine just leave this machine?
>
> `blabbermouth -- <command>` runs the command behind a local proxy, decrypts
> its HTTPS with a certificate authority that exists only in memory for that
> run, and checks every outgoing request for your git email, hostname,
> hardware ID and the secrets in your environment. It looks for them plain,
> base64-encoded and, for identifiers, hashed (md5, sha1, sha256), and reports which host got
> them, in which header or JSON field, and which subprocess sent them.
> `--redact` rewrites them before they leave; `--block` refuses the request
> (an API key is judged by whether it is going to the service it belongs to,
> when that is known).
>
> `blabbermouth demo` shows it on a deliberately leaky fake tool without
> sending anything off your machine.
>
> One real data point: a one-word `claude -p` run made 37 requests to 3 hosts
> and sent 924 kB. My git email was in the prompt body. Nothing personal was
> in the telemetry request. I did not test the User-Agent leak from the
> GitHub issue, because that needs sending a real address to real sites.
>
> Limits, stated plainly: it only sees programs that honour proxy environment
> variables, it cannot decrypt Go programs on macOS or anything with pinned
> certificates (you get destinations and sizes), and I have only used it
> by hand on macOS (its tests also pass on Linux). It is not a sandbox.
>
> Zero dependencies, MIT. Built with Claude Code; I have read and run it, and
> the test suite runs offline. The proxy was fuzzed and stress-tested before
> release; the bugs that turned up (one crash, one 19-second freeze on crafted
> input, several leaks) and their fixes are in the changelog.
>
> https://github.com/Darshan4852/blabbermouth

Post on a weekday morning US Eastern time, and stay for the first two hours
to answer comments. Do not ask anyone to upvote.

## X / Twitter

> I wanted to know what my CLI tools send to the internet, so I made one that
> tells me.
>
> `npx blabbermouth -- <any command>`
>
> It decrypts the command's own HTTPS with a throwaway CA and looks for your
> email, hostname, hardware ID and secrets, even base64-encoded (and, except
> for secrets, hashed).
>
> [attach docs/demo.svg rendered as an image, or a screen recording of the demo]

Follow-up posts, one fact each:

> A one-word `claude -p` prompt: 37 requests, 3 hosts, 924 kB sent. My git
> email was in the prompt. `--redact` took it out and Claude still answered.

> The trick I like most: it knows your hardware UUID, so it recognises the
> "anonymous" sha256 machine ID that telemetry libraries send.

> What it can't do: see programs that ignore proxy settings, or decrypt Go
> binaries on macOS. It says so in the report instead of pretending.

## Reddit

Suitable: r/commandline, r/privacy, r/selfhosted, r/ClaudeAI, r/programming
(check each subreddit's self-promotion rule first). Use the Show HN text,
shortened, with the demo picture.

## After launch

- Turn every "it breaks X" report into a row in the tested table and, where
  possible, a test.
- The most-requested features will probably be: Linux and Windows support
  confirmed, chaining to a corporate proxy, seeing programs that bypass the
  proxy, and a persistent allow list. None of these exist yet.
