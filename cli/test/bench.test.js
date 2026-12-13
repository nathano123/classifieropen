// The benchmark in docs/BENCHMARKS.md runs from the repository, and its corpus behaves as documented.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const BENCH = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', '..', 'redteam', 'bench.mjs');

test('bench.mjs runs and reports both columns for redoubt-cli', () => {
  const r = spawnSync(process.execPath, [BENCH, '--n', '5'], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /^\| Found: secret formats redoubt-cli has rules for \(35 formats\) \| [\d.]+% \| [\d.]+% \|$/m);
  assert.match(r.stdout, /^\| Found: email addresses \| 100\.0% \| 100\.0% \|$/m);
  assert.match(r.stdout, /^\| UUID \| 0\.0% \| 0\.0% \|$/m);
});

test('evasion.mjs refuses an adapter that reports no positions', () => {
  const evasion = path.join(path.dirname(BENCH), 'evasion.mjs');
  const r = spawnSync(process.execPath, [evasion, '--adapter', path.join(path.dirname(BENCH), 'adapters', 'redoubt-presence.mjs')], { encoding: 'utf8' });
  assert.equal(r.status, 2);
  assert.match(r.stderr, /reports no positions/);
});

test('labelled real-shaped set: all positives found, no false alarms', () => {
  const labelled = path.join(path.dirname(BENCH), 'labelled.mjs');
  const r = spawnSync(process.execPath, [labelled], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /22\/22 positives found, 0\/24 false alarms/);
});
