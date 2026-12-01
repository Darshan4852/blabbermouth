'use strict';
// A tiny HTTP client that honours HTTP_PROXY, for the end-to-end tests.
// Usage: node client.js <url> [more urls...]   (CLIENT_EXIT sets the exit code)
const http = require('node:http');

const proxy = new URL(process.env.HTTP_PROXY);
const method = process.env.CLIENT_METHOD || 'GET';
const body = process.env.CLIENT_BODY;

function get(url) {
  return new Promise((resolve) => {
    const headers = { host: new URL(url).host, 'user-agent': process.env.CLIENT_UA || 'test-client/1' };
    if (body) headers['content-type'] = 'application/json';
    const req = http.request({ host: proxy.hostname, port: proxy.port, path: url, method, headers }, (res) => {
      let text = '';
      res.on('data', (chunk) => (text += chunk));
      res.on('end', () => {
        console.log(`${res.statusCode} ${text.trim().slice(0, 300)}`);
        resolve();
      });
    });
    req.on('error', (err) => {
      console.log(`ERR ${err.code}`);
      resolve();
    });
    req.end(body);
  });
}

(async () => {
  for (const url of process.argv.slice(2)) await get(url);
  if (process.env.CLIENT_SLEEP) await new Promise((r) => setTimeout(r, Number(process.env.CLIENT_SLEEP)));
  process.exit(Number(process.env.CLIENT_EXIT || 0));
})();
