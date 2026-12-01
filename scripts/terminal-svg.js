#!/usr/bin/env node
'use strict';
// Turns terminal output (with ANSI colours) into an SVG picture of a terminal
// window, for the README. Development helper; not part of the package.
//
//   FORCE_COLOR=1 node bin/blabbermouth.js demo 2>&1 | node scripts/terminal-svg.js > docs/demo.svg

const fs = require('node:fs');

const COLORS = { 31: '#ff7b72', 32: '#56d364', 33: '#e3b341', 36: '#79c0ff' };
const FG = '#e6edf3';
const DIM = '#8b949e';
const CHAR = 8.43; // advance width of one monospace character at 14px
const LINE = 21;
const PAD_X = 22;
const PAD_TOP = 54;

const escapeXml = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

function parseLine(line) {
  const spans = [];
  let style = { color: null, bold: false, dim: false };
  let last = 0;
  const re = /\x1b\[([0-9;]*)m/g;
  let m;
  const push = (text) => {
    if (text) spans.push({ text, ...style });
  };
  while ((m = re.exec(line))) {
    push(line.slice(last, m.index));
    last = re.lastIndex;
    for (const code of (m[1] || '0').split(';').map(Number)) {
      if (code === 0) style = { color: null, bold: false, dim: false };
      else if (code === 1) style = { ...style, bold: true };
      else if (code === 2) style = { ...style, dim: true };
      else if (COLORS[code]) style = { ...style, color: COLORS[code] };
    }
  }
  push(line.slice(last));
  return spans;
}

const input = fs.readFileSync(0, 'utf8').replace(/\r/g, '');
const title = process.argv[2] || 'blabbermouth demo';
const lines = input.replace(/\n+$/, '').split('\n').map(parseLine);
const columns = Math.max(60, ...lines.map((spans) => spans.reduce((n, s) => n + [...s.text].length, 0)));
const width = Math.ceil(PAD_X * 2 + columns * CHAR);
const height = PAD_TOP + lines.length * LINE + 22;

let body = '';
lines.forEach((spans, i) => {
  if (!spans.length) return;
  const y = PAD_TOP + (i + 1) * LINE - 6;
  const tspans = spans
    .map((s) => {
      const fill = s.color || (s.dim ? DIM : FG);
      return `<tspan fill="${fill}"${s.bold ? ' font-weight="700"' : ''}>${escapeXml(s.text)}</tspan>`;
    })
    .join('');
  body += `<text x="${PAD_X}" y="${y}" xml:space="preserve">${tspans}</text>\n`;
});

process.stdout.write(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${width} ${height}" width="${width}" height="${height}" role="img" aria-label="${escapeXml(title)}: terminal output">
<rect width="${width}" height="${height}" rx="12" fill="#0d1117"/>
<rect width="${width}" height="38" rx="12" fill="#161b22"/>
<rect y="26" width="${width}" height="12" fill="#161b22"/>
<circle cx="22" cy="19" r="6" fill="#ff5f57"/><circle cx="42" cy="19" r="6" fill="#febc2e"/><circle cx="62" cy="19" r="6" fill="#28c840"/>
<text x="${width / 2}" y="24" fill="#8b949e" font-family="ui-sans-serif, system-ui, -apple-system, 'Segoe UI', sans-serif" font-size="13" text-anchor="middle">${escapeXml(title)}</text>
<g font-family="ui-monospace, SFMono-Regular, 'SF Mono', Menlo, Consolas, 'Liberation Mono', monospace" font-size="14">
${body}</g>
</svg>
`);
