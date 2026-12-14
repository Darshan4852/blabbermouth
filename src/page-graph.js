'use strict';
// The geometry of the report's two pictures: where each server sits around
// your computer, and when each message went. Plain arithmetic, kept apart from
// the page so that it can be tested. Sent to the browser as text, like
// page-client.js, so each function uses nothing from outside its own body.

// stops: servers, the worst first, as page-client's stopsOf gives them.
// Wide: your computer in the middle and the servers in a ring around it.
// Narrow (a phone): your computer on the left and the servers in a column,
// so that no name has to shrink to fit.
function layoutGraph(stops, { narrow = false, max = 12 } = {}) {
  const many = stops.length > max;
  const picked = many ? stops.slice(0, max - 1) : stops.slice();
  const rest = stops.slice(picked.length);
  const nodes = picked.map((stop) => ({ host: stop.host, state: stop.state, sent: stop.sent || 0, requests: stop.requests || 0, blocked: stop.blocked || 0, more: 0 }));
  if (rest.length) {
    nodes.push({
      host: null, more: rest.length, state: rest[0].state,
      sent: rest.reduce((n, s) => n + (s.sent || 0), 0), requests: rest.reduce((n, s) => n + (s.requests || 0), 0), blocked: rest.reduce((n, s) => n + (s.blocked || 0), 0),
    });
  }
  const most = Math.max(1, ...nodes.map((n) => n.sent));
  const busiest = Math.max(1, ...nodes.map((n) => n.requests));
  // Thickness by bytes sent, on a log scale so a small leak still shows.
  const thickness = (sent) => Math.round((2 + 12 * (Math.log(1 + sent) / Math.log(1 + most))) * 10) / 10;
  // A blocked message sent nothing, but the line to its wall should still show.
  const width = (node) => (node.state === 'stopped' ? Math.max(5, thickness(node.sent)) : thickness(node.sent));
  const radius = (requests) => Math.round((7 + 7 * Math.sqrt(requests / busiest)) * 10) / 10;
  const round = (n) => Math.round(n * 10) / 10;
  // Too long: keep both ends, since the start tells servers apart and the end says whose they are.
  const cut = (text, room) => (text.length > room ? `${text.slice(0, Math.ceil((room - 1) / 2))}…${text.slice(text.length - Math.floor((room - 1) / 2))}` : text);
  const label = (node, room) => (node.more ? `${node.more} more server${node.more === 1 ? '' : 's'}` : cut(node.host, room));
  // A stopped message ends at a wall short of the server.
  const STOP_AT = 0.62;

  if (narrow) {
    const row = 46;
    const wide = 360;
    const height = Math.max(150, nodes.length * row + 30);
    const me = { x: 48, y: height / 2, r: 34 };
    const nx = 156;
    for (const [i, node] of nodes.entries()) {
      node.r = radius(node.requests);
      node.x = nx;
      node.y = round(15 + row / 2 + i * row);
      node.w = width(node);
      node.label = label(node, 23);
      node.lx = nx + node.r + 9;
      node.ly = node.y;
      node.anchor = 'start';
      const sx = me.x + me.r;
      const ex = node.state === 'stopped' ? round(nx - node.r - 30) : round(nx - node.r);
      const mid = round((sx + ex) / 2);
      node.d = `M${sx} ${round(me.y)} C${mid} ${round(me.y)} ${mid} ${node.y} ${ex} ${node.y}`;
      node.wall = node.state === 'stopped' ? { x1: ex + 6, y1: round(node.y - 11), x2: ex + 6, y2: round(node.y + 11) } : null;
    }
    return { width: wide, height, me, nodes };
  }

  const wide = 920;
  const height = nodes.length > 8 ? 520 : 440;
  const me = { x: wide / 2, y: height / 2, r: 54 };
  const rx = wide / 2 - 232;
  const ry = height / 2 - 52;
  for (const [i, node] of nodes.entries()) {
    // From the top, clockwise, the worst first. One server sits to the right.
    const angle = nodes.length === 1 ? 0 : -Math.PI / 2 + (2 * Math.PI * i) / nodes.length;
    const cos = Math.cos(angle);
    const sin = Math.sin(angle);
    node.r = radius(node.requests);
    node.x = round(me.x + rx * cos);
    node.y = round(me.y + ry * sin);
    node.w = width(node);
    node.label = label(node, 28);
    const side = Math.abs(cos) < 0.25 ? 0 : Math.sign(cos);
    node.anchor = side > 0 ? 'start' : side < 0 ? 'end' : 'middle';
    node.lx = round(node.x + side * (node.r + 10));
    node.ly = round(side ? node.y : node.y + Math.sign(sin || -1) * (node.r + 16));
    const len = Math.hypot(node.x - me.x, node.y - me.y);
    const ux = (node.x - me.x) / len;
    const uy = (node.y - me.y) / len;
    const from = me.r + 4;
    const to = node.state === 'stopped' ? from + (len - from - node.r) * STOP_AT : len - node.r;
    node.d = `M${round(me.x + ux * from)} ${round(me.y + uy * from)} L${round(me.x + ux * to)} ${round(me.y + uy * to)}`;
    node.wall = node.state === 'stopped' ? { x1: round(me.x + ux * (to + 6) - uy * 12), y1: round(me.y + uy * (to + 6) + ux * 12), x2: round(me.x + ux * (to + 6) + uy * 12), y2: round(me.y + uy * (to + 6) - ux * 12) } : null;
  }
  return { width: wide, height, me, nodes };
}

// What one message carried, by the same colours as the rest of the report.
function stateOfMessage(r) {
  const found = (r.findings || []).filter((f) => f.class !== 'credential');
  if (r.blocked || (found.length && found.every((f) => f.redacted))) return found.length || r.blocked ? 'stopped' : 'clean';
  const live = found.filter((f) => !f.redacted);
  if (live.some((f) => f.class === 'leak' && f.severity === 'high')) return 'leaked';
  if (live.some((f) => f.class === 'leak' && f.severity === 'medium')) return 'ident';
  if (live.some((f) => f.class === 'prompt')) return 'prompt';
  if (live.some((f) => f.class === 'leak')) return 'minor';
  if ((r.findings || []).some((f) => f.class === 'credential' && !f.verified)) return 'key';
  if (found.length) return 'stopped';
  return r.inspected === false ? 'dark' : 'clean';
}

// One lane per server (the busiest few, the rest share a lane), time across.
// messages: { id, host, t0, state }; order: hosts in the order of the graph.
function layoutTimeline(messages, order, { narrow = false, lanes: most = 8, start } = {}) {
  const timed = messages.filter((m) => typeof m.t0 === 'number' && Number.isFinite(m.t0));
  if (timed.length < 2) return null;
  const first = typeof start === 'number' && start <= Math.min(...timed.map((m) => m.t0)) ? start : Math.min(...timed.map((m) => m.t0));
  const span = Math.max(1, Math.max(...timed.map((m) => m.t0)) - first);
  const seen = new Set(timed.map((m) => m.host));
  const hosts = order.filter((h) => seen.has(h));
  for (const m of timed) if (!hosts.includes(m.host)) hosts.push(m.host);
  const own = hosts.length > most ? hosts.slice(0, most - 1) : hosts;
  const others = hosts.length > own.length;
  const names = [...own, ...(others ? [null] : [])];
  const width = narrow ? 360 : 920;
  // On a phone each server's name sits above its row, so it keeps its room.
  const left = narrow ? 14 : 230;
  const right = narrow ? 14 : 18;
  const lane = narrow ? 46 : 34;
  const top = narrow ? 4 : 12;
  const height = top + names.length * lane + 34;
  const round = (n) => Math.round(n * 10) / 10;
  const x = (t) => round(left + ((t - first) / span) * (width - left - right));
  const dotY = (i) => round(top + lane * i + (narrow ? 32 : lane / 2));
  const laneOf = (host) => { const i = own.indexOf(host); return i === -1 ? own.length : i; };
  const cut = (text, room) => (text.length > room ? `${text.slice(0, Math.ceil((room - 1) / 2))}…${text.slice(text.length - Math.floor((room - 1) / 2))}` : text);
  return {
    width, height, left, right, span,
    lanes: names.map((host, i) => ({
      host, label: host === null ? `${hosts.length - own.length} other servers` : cut(host, narrow ? 40 : 30), y: dotY(i),
      lx: narrow ? left : left - 12, ly: narrow ? round(dotY(i) - 17) : dotY(i), anchor: narrow ? 'start' : 'end',
    })),
    dots: timed.map((m) => ({ id: m.id, host: m.host, state: m.state, at: m.t0 - first, x: x(m.t0), y: dotY(laneOf(m.host)) })),
    ticks: [0, 0.5, 1].map((f) => ({ at: Math.round(span * f), x: round(left + f * (width - left - right)) })),
    axis: round(top + names.length * lane + 6),
  };
}

module.exports = { layoutGraph, layoutTimeline, stateOfMessage };
