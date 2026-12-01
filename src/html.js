'use strict';
// The static HTML report: the dashboard page with the run embedded in it.
const { renderPage } = require('./page');

function renderHtml(summary, records) {
  return renderPage({ summary, records, live: false });
}

module.exports = { renderHtml };
