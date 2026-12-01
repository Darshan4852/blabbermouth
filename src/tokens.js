'use strict';
// Recognises well-known credential formats in text.
//
// This used to be a list of regular expressions, and one of them (JSON Web
// Tokens) took 19 seconds on 256 kB of "eyJ-eyJ-eyJ-...": every "eyJ" started
// a match attempt that ran to the end of the text before failing. Everything
// passing through the proxy is scanned on the one thread that also moves the
// traffic, so a file like that, read by an agent and sent in a prompt, would
// have frozen the command being watched.
//
// So this is written by hand to be linear: one pass finds the places a token
// could start, and each attempt either does a bounded amount of work or
// consumes what it looked at.

const isDigit = (c) => c >= 48 && c <= 57;
const isUpper = (c) => c >= 65 && c <= 90;
const isLower = (c) => c >= 97 && c <= 122;
const isAlnum = (c) => isDigit(c) || isUpper(c) || isLower(c);
const isWord = (c) => isAlnum(c) || c === 95; // [A-Za-z0-9_]
const isUrlSafe = (c) => isWord(c) || c === 45; // [A-Za-z0-9_-]
const isUpperNum = (c) => isDigit(c) || isUpper(c);
const isAlnumDash = (c) => isAlnum(c) || c === 45;

// End of the run of characters accepted by `accepts`, looking no further
// than `limit` characters.
function runEnd(text, from, accepts, limit = Infinity) {
  const stop = Math.min(text.length, from + limit);
  let i = from;
  while (i < stop && accepts(text.charCodeAt(i))) i++;
  return i;
}

// A token that is a fixed prefix followed by one run of characters.
//   min/max   allowed length of the run (max omitted: any length)
//   boundary  the run must not be followed by a letter, digit or underscore
function prefixed(type, prefix, accepts, { min, max, boundary = false }) {
  return { type, prefix, accepts, min, max, boundary, bounded: max !== undefined };
}

// Keyed by the first character of the prefix, so the main loop does nothing
// at all for most characters.
const BY_FIRST_CHAR = new Map();
function register(rule) {
  const first = rule.prefix.charCodeAt(0);
  if (!BY_FIRST_CHAR.has(first)) BY_FIRST_CHAR.set(first, []);
  BY_FIRST_CHAR.get(first).push(rule);
}

for (const kind of ['p', 'o', 'u', 's', 'r']) register(prefixed('GitHub token', `gh${kind}_`, isAlnum, { min: 36, max: 255, boundary: true }));
register(prefixed('GitHub token', 'github_pat_', isWord, { min: 22, max: 255, boundary: true }));
register({ type: 'Anthropic', prefix: 'sk-ant-', special: 'anthropic' }); // must come before the plain "sk-" rule
register({ type: 'OpenAI API key', prefix: 'sk-', accepts: isUrlSafe, min: 32, not: 'ant-' });
register(prefixed('AWS access key ID', 'AKIA', isUpperNum, { min: 16, max: 16, boundary: true }));
register(prefixed('AWS access key ID', 'ASIA', isUpperNum, { min: 16, max: 16, boundary: true }));
for (const kind of ['a', 'b', 'e', 'o', 'p', 'r', 's']) register(prefixed('Slack token', `xox${kind}-`, isAlnumDash, { min: 10 }));
register(prefixed('Google API key', 'AIza', isUrlSafe, { min: 35, max: 35, boundary: true }));
register(prefixed('npm token', 'npm_', isAlnum, { min: 36, max: 36, boundary: true }));
register(prefixed('GitLab token', 'glpat-', isUrlSafe, { min: 20 }));
register(prefixed('Stripe secret key', 'sk_live_', isAlnum, { min: 24 }));
register(prefixed('Stripe secret key', 'rk_live_', isAlnum, { min: 24 }));
register(prefixed('Hugging Face token', 'hf_', isAlnum, { min: 30, boundary: true }));
register({ type: 'private key', prefix: '-----BEGIN ', special: 'pem' });
register({ type: 'JWT', prefix: 'eyJ', special: 'jwt' });

const PEM_HEADER = /^-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----/; // only ever run on a 64-character window

// Try one rule at position i. Returns { type, end } or null. `state` carries
// what earlier attempts already established, so no stretch of text is walked
// again and again.
function attempt(text, i, rule, state) {
  const afterPrefix = i + rule.prefix.length;

  if (rule.special === 'pem') {
    const m = PEM_HEADER.exec(text.substr(i, 64));
    return m ? { type: rule.type, end: i + m[0].length } : null;
  }

  if (rule.special === 'jwt') {
    // eyJ<run>.eyJ<run>.<run>, each run at least 10 characters. If the first
    // run does not end in a dot, no "eyJ" inside that run can start a token
    // either: it would end at the same place.
    if (i < state.jwtDeadUntil) return null;
    const firstEnd = runEnd(text, afterPrefix, isUrlSafe);
    if (text.charCodeAt(firstEnd) !== 46 /* . */) {
      state.jwtDeadUntil = firstEnd;
      return null;
    }
    if (firstEnd - afterPrefix < 10 || !text.startsWith('eyJ', firstEnd + 1)) return null;
    const secondStart = firstEnd + 4;
    const secondEnd = runEnd(text, secondStart, isUrlSafe);
    if (secondEnd - secondStart < 10 || text.charCodeAt(secondEnd) !== 46) return null;
    const thirdEnd = runEnd(text, secondEnd + 1, isUrlSafe);
    return thirdEnd - (secondEnd + 1) >= 10 ? { type: rule.type, end: thirdEnd } : null;
  }

  if (rule.special === 'anthropic') {
    // sk-ant-oat01-... is an OAuth token; anything else after sk-ant- is an API key.
    let j = afterPrefix;
    let type = 'Anthropic API key';
    if (text.charCodeAt(j) === 111 /* o */ && isLower(text.charCodeAt(j + 1)) && isLower(text.charCodeAt(j + 2))) {
      let k = runEnd(text, j + 3, isDigit, 8);
      if (text.charCodeAt(k) === 45 /* - */) {
        type = 'Anthropic OAuth token';
        j = k + 1;
      }
    }
    const end = runEnd(text, j, isUrlSafe);
    return end - j >= 24 ? { type, end } : null;
  }

  if (rule.not && text.startsWith(rule.not, afterPrefix)) return null;

  if (rule.bounded) {
    // Look one character past the maximum: enough to know the run is too long.
    const end = runEnd(text, afterPrefix, rule.accepts, rule.max + 1);
    const length = end - afterPrefix;
    if (length < rule.min || length > rule.max) return null;
    if (rule.boundary && isWord(text.charCodeAt(end))) return null;
    return { type: rule.type, end };
  }

  // Unbounded run. A long run always ends in a match (and is then skipped),
  // except when a boundary is required and missing, and in that case the
  // run cannot contain another prefix of the same rule.
  const end = runEnd(text, afterPrefix, rule.accepts);
  if (end - afterPrefix < rule.min) return null;
  if (rule.boundary && isWord(text.charCodeAt(end))) return null;
  return { type: rule.type, end };
}

// Find credential-shaped tokens. Returns [{ type, start, end }], in order,
// never overlapping, at most `limit` of them.
function findTokens(text, limit = 200) {
  const found = [];
  const state = { jwtDeadUntil: 0 };
  const length = text.length;
  for (let i = 0; i < length; i++) {
    const rules = BY_FIRST_CHAR.get(text.charCodeAt(i));
    if (rules === undefined) continue;
    for (const rule of rules) {
      if (!text.startsWith(rule.prefix, i)) continue;
      // A token starts at a word boundary (a PEM header starts anywhere).
      if (rule.special !== 'pem' && i > 0 && isWord(text.charCodeAt(i - 1))) continue;
      const hit = attempt(text, i, rule, state);
      if (!hit) continue;
      found.push({ type: hit.type, start: i, end: hit.end });
      if (found.length >= limit) return found;
      i = hit.end - 1; // the loop's i++ moves past the token
      break;
    }
  }
  return found;
}

module.exports = { findTokens };
