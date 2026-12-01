'use strict';
// HAR 1.2 export, for opening a run in browser devtools or any HAR viewer.
// It is built from what a run keeps, so there are no header values and no
// bodies in it: destinations, timings, sizes, and what was found.

function toHar(summary, records) {
  return {
    log: {
      version: '1.2',
      creator: { name: 'blabbermouth', version: summary.version || '' },
      comment: `${summary.command} — ${summary.verdictWord}: ${summary.verdictDetail}`,
      entries: records
        .filter((r) => r.inspected)
        .map((r) => {
          const scheme = r.protocol === 'http' || r.protocol === 'ws' ? 'http' : 'https';
          const defaultPort = scheme === 'http' ? 80 : 443;
          const url = `${scheme}://${r.host}${r.port && r.port !== defaultPort ? `:${r.port}` : ''}${r.path || '/'}`;
          const query = (r.path || '').split('?')[1] || '';
          return {
            startedDateTime: new Date(r.t0).toISOString(),
            time: r.dur || 0,
            request: {
              method: r.method,
              url,
              httpVersion: r.httpVersion === '2' ? 'HTTP/2' : `HTTP/${r.httpVersion || '1.1'}`,
              cookies: [],
              headers: r.reqContentType ? [{ name: 'content-type', value: r.reqContentType }] : [],
              queryString: query ? query.split('&').map((pair) => ({ name: pair.split('=')[0], value: pair.split('=').slice(1).join('=') })) : [],
              headersSize: -1,
              bodySize: r.reqBytes || 0,
            },
            response: {
              status: r.status || 0,
              statusText: '',
              httpVersion: r.httpVersion === '2' ? 'HTTP/2' : `HTTP/${r.httpVersion || '1.1'}`,
              cookies: [],
              headers: r.resContentType ? [{ name: 'content-type', value: r.resContentType }] : [],
              content: { size: r.resBytes || 0, mimeType: r.resContentType || '' },
              redirectURL: '',
              headersSize: -1,
              bodySize: r.resBytes || 0,
            },
            cache: {},
            timings: { send: 0, wait: r.dur || 0, receive: 0 },
            _blabbermouth: { category: r.category, client: r.client, findings: r.findings, ids: r.ids, blocked: r.blocked, note: r.note },
          };
        }),
    },
  };
}

module.exports = { toHar };
