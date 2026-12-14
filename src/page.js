'use strict';
// One self-contained page, used three ways: as the HTML report (data
// embedded), as the live dashboard (data streamed over server-sent events),
// and as a reader for saved runs. No external assets.

const { CSS } = require('./page-style');
const { client } = require('./page-client');
const { layoutGraph, layoutTimeline, stateOfMessage } = require('./page-graph');

// live: updates will follow. server: there is a blabbermouth behind the page
// that can list, open and delete saved runs. summary may be null then.
function renderPage({ summary, records = [], live = false, server = false, version = '' }) {
  const data = JSON.stringify({ summary, records, live, server }).replace(/</g, '\\u003c').split(String.fromCharCode(0x2028)).join('').split(String.fromCharCode(0x2029)).join('');
  const plain = (text) => String(text || '').replace(/[<&]/g, '');
  const title = `${live ? 'live' : summary ? summary.verdictWord || 'report' : 'saved runs'} · blabbermouth`;
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>${plain(title)}</title>
<style>${CSS}</style>
</head>
<body>
<a class="skip" href="#content">Skip to the report</a>
<header class="top">
  <div class="wrap">
    <a class="name" href="#overview"><span id="logo"></span>blabbermouth</a>
    <nav id="nav" aria-label="Pages"></nav>
    <button class="btn bell" id="bell" type="button" aria-expanded="false" aria-controls="notes-panel" hidden>Notes <span class="n" id="bell-n"></span></button>
    <button class="btn" id="theme" type="button">Theme</button>
  </div>
</header>
<aside class="panel" id="notes-panel" aria-labelledby="notes-title" hidden>
  <div class="panel-head"><h2 id="notes-title">Notes</h2><button class="btn" id="notes-close" type="button">Close</button></div>
  <p class="how">Things to know about this run. They do not change the report.</p>
  <div id="notes-list"></div>
</aside>
<div id="hero"></div>
<main class="wrap" id="content" tabindex="-1">
  <div id="back" hidden></div>
  <section id="page-overview" hidden></section>
  <section id="page-data" hidden></section>
  <section id="page-servers" hidden>
    <h1>Servers</h1>
    <p class="lead" id="servers-lead"></p>
    <div class="tools"><input type="search" id="find" placeholder="Find a server or a thing of yours" aria-label="Find a server" autocomplete="off" spellcheck="false"></div>
    <div id="server-list"></div>
  </section>
  <section id="page-fix" hidden></section>
  <section id="page-messages" hidden>
    <h1>Messages</h1>
    <p class="lead">Everything that was sent, in order. Select one for its details.</p>
    <div class="tools">
      <input type="search" id="filter" placeholder="Find a server, address or program" aria-label="Find messages" autocomplete="off" spellcheck="false">
      <label><input type="checkbox" id="flagged">only leaks</label>
      <span class="count" id="count"></span>
    </div>
    <div id="list"></div>
  </section>
  <section id="page-runs" hidden></section>
  <footer>Made on your computer by blabbermouth ${plain((summary && summary.version) || version)}. This page loads nothing from the internet, and the contents of messages are not kept.</footer>
</main>
<script id="data" type="application/json">${data}</script>
<script>(${client.toString()})(${layoutGraph.toString()}, ${layoutTimeline.toString()}, ${stateOfMessage.toString()});</script>
</body>
</html>
`;
}

module.exports = { renderPage };
