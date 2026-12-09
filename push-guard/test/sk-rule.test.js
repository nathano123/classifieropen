// A bare "sk-" key must look like a key: long enough, and random (digits and letters). CSS classes and slugs are not.
import test from 'node:test';
import assert from 'node:assert/strict';
import { scanLine } from '../scan.js';
import { scanText } from '../../cli/presence.js';

const sk = (body) => ['sk', body].join('-');
const rnd = (set, n, seed = 7) => Array.from({ length: n }, (_, i) => set[(i * 31 + seed * 17 + i * i) % set.length]).join('');
const ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';

test('sk- followed by words is not a key', () => {
  for (const body of ['buttonprimary', 'navigationbar', 'skeletonloader', 'abcdefghijklmnop', 'ProductCardTitle', 'v2layout']) {
    const line = `<div class="${sk(body)}">`;
    assert.deepEqual(scanText(line), [], line);
    assert.deepEqual(scanLine(line, 'src/a.html'), [], line);
  }
});

test('sk- keys in the old OpenAI and the 32-hex shapes are still found', () => {
  for (const body of [rnd(ALNUM, 48), rnd('0123456789abcdef', 32)]) {
    const line = `key = ${sk(body)}`;
    assert.equal(scanText(line).length, 1, line);
  }
});
