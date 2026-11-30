import test from 'node:test';
import assert from 'node:assert/strict';
import { chunks, mergeFindings, detectInChunks } from '../chunks.mjs';

const EMAIL = /[a-z0-9.]+@[a-z0-9.-]+\.[a-z]{2,}/g;
const detect = (t) => [...t.matchAll(EMAIL)].map((m) => ({ start: m.index, end: m.index + m[0].length, type: 'email' }));

test('pieces cover the whole text and overlap', () => {
  const text = 'word '.repeat(10000);
  const parts = [...chunks(text, 1000, 100)];
  assert.equal(parts[0][0], 0);
  const [lo, last] = parts.at(-1);
  assert.equal(lo + last.length, text.length);
  for (let i = 1; i < parts.length; i++) assert.ok(parts[i][0] < parts[i - 1][0] + parts[i - 1][1].length, 'overlap');
});

test('a value cut by a piece edge is still found whole, and only once', async () => {
  // filler without spaces or newlines, so the cut cannot land at a clean boundary
  const filler = 'x,'.repeat(497);
  const text = filler + 'maren.lindqvist@example.org' + filler + 'odile.quigley@example.net' + filler;
  const want = detect(text);
  const got = await detectInChunks(text, detect, { size: 1000, overlap: 100 });
  assert.deepEqual(got.map((f) => text.slice(f.start, f.end)), want.map((f) => text.slice(f.start, f.end)));
  // without overlap the values on the cuts are lost or broken: proves the test can fail
  const noOverlap = await detectInChunks(text, detect, { size: 1000, overlap: 0 });
  assert.notDeepEqual(noOverlap.map((f) => text.slice(f.start, f.end)), want.map((f) => text.slice(f.start, f.end)));
});

test('same result as one piece on a long mixed text', async () => {
  let text = '';
  for (let i = 0; text.length < 60000; i++) text += `row ${i} contact u${i}@corp${i % 7}.example.com today\n`;
  const one = detect(text);
  const many = await detectInChunks(text, detect, { yieldBetween: false });
  assert.deepEqual(many, one);
});

test('the event loop runs between pieces', async () => {
  let ticks = 0;
  const timer = setInterval(() => ticks++, 0);
  await detectInChunks('a '.repeat(60000), (t) => { const s = Date.now(); while (Date.now() - s < 5); return []; });
  clearInterval(timer);
  assert.ok(ticks > 0);
});

test('mergeFindings drops contained fragments of the same type only', () => {
  const f = mergeFindings([{ start: 0, end: 10, type: 'a' }, { start: 2, end: 5, type: 'a' }, { start: 2, end: 5, type: 'b' }]);
  assert.deepEqual(f.map((x) => x.type), ['a', 'b']);
});
