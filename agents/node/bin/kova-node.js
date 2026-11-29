#!/usr/bin/env node
'use strict';

const { runMain } = require('../src/cli');

runMain(process.argv.slice(2)).then(
  (code) => {
    process.exitCode = code;
  },
  (err) => {
    process.stderr.write(`kova-node: ${err && err.message ? err.message : err}\n`);
    process.exitCode = 1;
  }
);
