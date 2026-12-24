'use strict';
// Just enough of a browser to run the report page's own script in a test:
// elements, text, attributes, classes, events and a few selectors. No layout
// and no HTML parser, which keeps the page honest: it may only build itself
// through these calls.

const vm = require('node:vm');

class Text {
  constructor(text) { this.nodeType = 3; this.data = String(text); this.parentNode = null; }
  get textContent() { return this.data; }
}

class Element {
  constructor(doc, tag, ns = null) {
    this.nodeType = 1;
    this.ownerDocument = doc;
    this.tagName = tag;
    this.namespaceURI = ns;
    this.attributes = new Map();
    this.childNodes = [];
    this.parentNode = null;
    this.listeners = {};
    const node = this;
    this.classList = {
      list: () => (node.getAttribute('class') || '').split(/\s+/).filter(Boolean),
      contains: (c) => node.classList.list().includes(c),
      add: (...cs) => node.setAttribute('class', [...new Set([...node.classList.list(), ...cs])].join(' ')),
      remove: (...cs) => node.setAttribute('class', node.classList.list().filter((x) => !cs.includes(x)).join(' ')),
      toggle: (c, on) => { const want = on === undefined ? !node.classList.contains(c) : !!on; if (want) node.classList.add(c); else node.classList.remove(c); return want; },
    };
    const name = (k) => `data-${k.replace(/[A-Z]/g, (m) => `-${m.toLowerCase()}`)}`;
    this.dataset = new Proxy({}, {
      get: (_, k) => (typeof k === 'string' ? node.getAttribute(name(k)) ?? undefined : undefined),
      set: (_, k, v) => { node.setAttribute(name(k), v); return true; },
    });
  }
  setAttribute(k, v) { this.attributes.set(k, String(v)); }
  getAttribute(k) { return this.attributes.has(k) ? this.attributes.get(k) : null; }
  removeAttribute(k) { this.attributes.delete(k); }
  hasAttribute(k) { return this.attributes.has(k); }
  get id() { return this.getAttribute('id') || ''; }
  get className() { return this.getAttribute('class') || ''; }
  set className(v) { this.setAttribute('class', v); }
  get hidden() { return this.hasAttribute('hidden'); }
  set hidden(v) { if (v) this.setAttribute('hidden', ''); else this.removeAttribute('hidden'); }
  get disabled() { return this.hasAttribute('disabled'); }
  set disabled(v) { if (v) this.setAttribute('disabled', ''); else this.removeAttribute('disabled'); }
  get children() { return this.childNodes.filter((n) => n.nodeType === 1); }
  get textContent() { return this.childNodes.map((n) => n.textContent).join(''); }
  set textContent(v) { this.replaceChildren(String(v)); }
  adopt(child) {
    const node = typeof child === 'string' ? new Text(child) : child;
    if (node.parentNode) node.parentNode.childNodes.splice(node.parentNode.childNodes.indexOf(node), 1);
    node.parentNode = this;
    return node;
  }
  append(...children) { for (const c of children) this.childNodes.push(this.adopt(c)); }
  replaceChildren(...children) {
    for (const c of this.childNodes) c.parentNode = null;
    this.childNodes = [];
    this.append(...children);
  }
  remove() { if (this.parentNode) this.parentNode.childNodes.splice(this.parentNode.childNodes.indexOf(this), 1); this.parentNode = null; }
  addEventListener(type, fn) { (this.listeners[type] ||= []).push(fn); }
  removeEventListener(type, fn) { this.listeners[type] = (this.listeners[type] || []).filter((f) => f !== fn); }
  dispatch(type, extra = {}) {
    const event = { type, target: this, defaultPrevented: false, preventDefault() { this.defaultPrevented = true; }, stopPropagation() {}, ...extra };
    for (const fn of this.listeners[type] || []) fn(event);
    return event;
  }
  click() { this.dispatch('click'); }
  focus() { this.ownerDocument.activeElement = this; }
  blur() {}
  select() {}
  scrollIntoView() {}
  * walk() { for (const c of this.children) { yield c; yield* c.walk(); } }
  matches(selector) { return selector.split(',').some((one) => matchOne(this, one.trim())); }
  querySelectorAll(selector) { return [...this.walk()].filter((n) => n.matches(selector)); }
  querySelector(selector) { return this.querySelectorAll(selector)[0] || null; }
}

// Tag, .class, [attr] and [attr="value"], one compound selector at a time.
function matchOne(node, selector) {
  const re = /([a-zA-Z][\w-]*)|\.([\w-]+)|\[([\w-]+)(?:="([^"]*)")?\]/g;
  let m;
  let used = 0;
  while ((m = re.exec(selector))) {
    used += m[0].length;
    if (m[1] && node.tagName.toLowerCase() !== m[1].toLowerCase()) return false;
    if (m[2] && !node.classList.contains(m[2])) return false;
    if (m[3] && (m[4] === undefined ? !node.hasAttribute(m[3]) : node.getAttribute(m[3]) !== m[4])) return false;
  }
  if (used !== selector.length) throw new Error(`fake-dom cannot match ${selector}`);
  return true;
}

// Runs the page's script with the page's own elements (every id in the HTML)
// and returns what a test needs to look at it.
function runPage(html, { width = 1280, hash = '#overview' } = {}) {
  const doc = {
    activeElement: null, title: '', listeners: {},
    createElement: (tag) => new Element(doc, tag),
    createElementNS: (ns, tag) => new Element(doc, tag, ns),
    createTextNode: (text) => new Text(text),
    addEventListener(type, fn) { (this.listeners[type] ||= []).push(fn); },
    execCommand: () => true,
  };
  doc.documentElement = new Element(doc, 'html');
  doc.body = new Element(doc, 'body');
  doc.documentElement.append(doc.body);
  for (const [, tag, attrs] of html.matchAll(/<([a-z]+)\b([^>]*\bid="[^"]+"[^>]*)>/g)) {
    const node = new Element(doc, tag);
    for (const [, k, v] of attrs.matchAll(/([\w-]+)(?:="([^"]*)")?/g)) node.setAttribute(k, v === undefined ? '' : v);
    doc.body.append(node);
  }
  const data = /<script id="data" type="application\/json">([\s\S]*?)<\/script>/.exec(html)[1];
  doc.getElementById = (id) => (id === 'data' ? { textContent: data } : [...doc.documentElement.walk()].find((n) => n.id === id) || null);
  doc.querySelectorAll = (s) => doc.documentElement.querySelectorAll(s);
  doc.querySelector = (s) => doc.documentElement.querySelector(s);
  const win = { innerWidth: width, listeners: {}, addEventListener(type, fn) { (this.listeners[type] ||= []).push(fn); }, scrollTo() {} };
  const script = /<script>([\s\S]*?)<\/script>/.exec(html)[1];
  const store = new Map();
  vm.runInNewContext(script, {
    document: doc, window: win, location: { hash },
    localStorage: { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => store.set(k, String(v)) },
    navigator: {}, setTimeout: () => 0, EventSource: class {}, fetch: async () => { throw new Error('no network in tests'); },
  });
  const resize = (w) => { win.innerWidth = w; for (const fn of win.listeners.resize || []) fn(); };
  return { document: doc, window: win, resize };
}

module.exports = { runPage };
