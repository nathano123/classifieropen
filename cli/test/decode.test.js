// Decode and rescan: base64, base64url, hex and URL encoding, two layers at most, ruled formats only. Synthetic values,
// built and encoded at run time, so this file holds no encoded value of its own.
import test from 'node:test';
import assert from 'node:assert/strict';
import { scanText } from '../presence.js';
import { decodedFindings } from '../decode.js';

const j = (...p) => p.join('');
const KEY = j('gh', 'p_', 'Zq8rT2vXw9KpN6bYcHs1JdF0gRtUeAm3Lx7c'); // synthetic push-guard:allow
const PASSWORD = j('Tr0ub4', 'dor&3xyz');
const b64 = (s) => Buffer.from(s).toString('base64');
const cats = (line) => scanText(line, 'notes.txt').map((i) => i.category);

test('an encoded key is reported as the format it is, once', () => {
  assert.deepEqual(cats(`echo ${b64(KEY)} | base64 -d`), ['API key']);
  assert.deepEqual(cats(`t=${Buffer.from(KEY).toString('base64url')}`), ['API key']);
  assert.deepEqual(cats(`k = "${Buffer.from(KEY).toString('hex')}"`), ['API key']);
  assert.deepEqual(cats(`u=${encodeURIComponent(j('postgres://svc:', 'Vq7Lm2Px9Rt4Wz', '@db.internal/app'))}`), ['Connection string']);
});

test('two layers are decoded, three are not (the documented limit)', () => {
  assert.deepEqual(cats(`x: ${b64(b64(KEY))}`), ['API key']);
  assert.deepEqual(cats(`x: ${b64(b64(b64(KEY)))}`), []);
});

test('a Kubernetes-style data field holding a whole .env is read line by line', () => {
  assert.deepEqual(cats(`  .env: ${b64(`API_KEY=${KEY}\nDB_PASSWORD=${PASSWORD}\n`)}`), ['API key', 'Password']);
});

test('decoded text adds no "Possible secret", and hashes, random bytes and prose add nothing', () => {
  const random = Buffer.from(Array.from({ length: 36 }, (_, i) => (i * 97 + 13) % 256));
  assert.deepEqual(decodedFindings(`blob ${random.toString('base64')}`, () => ['x']), []); // binary: not decoded
  assert.deepEqual(cats(b64('just an ordinary sentence with nothing in it at all')), []);
  assert.deepEqual(cats(`sha ${'9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08'}`), []);
  // base64 of a random-looking (unruled) string: decoded, but nothing ruled inside, so nothing added.
  assert.deepEqual(decodedFindings(b64(j('Qm9vZ2xl', 'U2VjcmV0', 'S2V5VmFs', 'dWUxMjM0', 'xYz')), () => []), []);
});

test('caps: oversized runs are skipped and the decoded total is bounded', () => {
  const huge = b64(`k ${KEY} `.repeat(1000)); // over 8,192 characters as one run
  assert.equal(decodedFindings(huge, () => ['API key']).length, 0);
  let calls = 0;
  const many = Array.from({ length: 100 }, () => b64(`line with ${KEY}`)).join(' ');
  assert.ok(decodedFindings(many, () => { calls++; return ['API key']; }).length <= 32);
  assert.ok(calls <= 64);
});

test('hostile input stays fast', () => {
  for (const text of ['QUJD'.repeat(250000), '%41'.repeat(300000), 'ab'.repeat(500000), (b64('a'.repeat(6000)) + ' ').repeat(100)]) {
    const t = performance.now();
    scanText(text, 'x.txt');
    assert.ok(performance.now() - t < 5000, `${(performance.now() - t).toFixed(0)} ms`);
  }
});
