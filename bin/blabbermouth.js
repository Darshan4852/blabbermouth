#!/usr/bin/env node
'use strict';
const { main } = require('../src/cli');

main(process.argv.slice(2)).then(
  (code) => process.exit(code),
  (err) => {
    process.stderr.write(`blabbermouth: ${(err && err.stack) || err}\n`);
    process.exit(70);
  },
);
