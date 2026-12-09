#!/usr/bin/env node
// redoubt-cli (Redoubt Open): shows what sensitive data is about to move. Reports only. Runs locally, no network.

import fs from 'node:fs';
import { cmdScan } from './scan.js';
import { cmdCi } from './ci.js';
import { cmdHook } from './hook.js';
import { cmdInit } from './init.js';

const USAGE = `Redoubt Open: see what sensitive data is about to move. Reports only, never blocks.

  redoubt-cli scan [path...]     scan files or folders (default: this folder)
  redoubt-cli scan -             scan standard input
  redoubt-cli init               add the observational Claude Code hook to this project
  redoubt-cli init --remove      remove it and restore the settings
  redoubt-cli ci <base>..<head>  scan the commits of a range (used by the GitHub Action)
  redoubt-cli --version
`;

const [cmd, ...args] = process.argv.slice(2);
// The hook and the CI check must never get in the way, even when they break.
const observing = cmd === 'hook' || cmd === 'ci' || args.includes('--never-fail');
if (observing) process.on('uncaughtException', () => process.exit(0));

async function main() {
  if (cmd === 'scan') return cmdScan(args);
  if (cmd === 'hook') return cmdHook();
  if (cmd === 'ci') return cmdCi(args);
  if (cmd === 'init') return cmdInit(args);
  if (cmd === '--version' || cmd === '-v') {
    process.stdout.write(JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version + '\n');
    return 0;
  }
  process.stdout.write(USAGE);
  return !cmd || cmd === '--help' || cmd === '-h' || cmd === 'help' ? 0 : 2;
}

main().then(
  (code) => { process.exitCode = code; },
  (err) => {
    process.stderr.write(`Redoubt: something went wrong (${err.code || err.name}). Nothing was checked.\n`);
    process.exitCode = observing ? 0 : 1;
  },
);
