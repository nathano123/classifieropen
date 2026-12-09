// Documentation email domains are not people, and the repository's own scan is clean.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { scanText } from '../presence.js';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const at = (local, domain) => [local, domain].join('@');

test('addresses at documentation domains (RFC 2606) are not reported; other addresses are', () => {
  for (const d of ['example.com', 'example.org', 'example.net', 'mail.example.com', 'EXAMPLE.ORG', 'corp.example']) {
    assert.deepEqual(scanText(`contact ${at('dana.levi', d)} today`), [], d);
  }
  for (const d of ['client-firm.test', 'examples.com', 'example.co', 'myexample.com', 'example.com.evil.io']) {
    assert.deepEqual(scanText(`contact ${at('dana.levi', d)} today`).map((i) => i.category), ['Email address'], d);
  }
});

test('the repository scans clean with its own rules', () => {
  const r = spawnSync(process.execPath, [path.join(ROOT, 'cli', 'bin.js'), 'scan', ROOT], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /^Redoubt: no sensitive items found by the rules in \d+ files\.$/m, r.stdout);
});
