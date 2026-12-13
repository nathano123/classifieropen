// Invisible and look-alike characters must not hide a secret, and ordinary non-English
// prose must not become a false alarm. Synthetic data only.
import test from 'node:test';
import assert from 'node:assert/strict';
import { scanText } from '../presence.js';

const cats = (line) => scanText(line, 'app.js').map((i) => i.category);
const KEY = ['sk-ant-', 'api03-', 'q9Zr4LmT2vXw8KpN6bYcHs1JdF0gRtUe'].join('');

test('invisible characters inside a key do not hide it', () => {
  assert.deepEqual(cats(KEY.replace('sk-', 'sk-\u200b')), ['API key']);
  assert.deepEqual(cats(KEY.slice(0, 15) + '\u2060' + KEY.slice(15)), ['API key']);
  assert.deepEqual(cats(KEY.replace('sk-', 'sk\u00ad-')), ['API key']);
});

test('look-alike letters do not hide a key or a password label', () => {
  assert.deepEqual(cats(KEY.replace('ant', '\u0430nt')), ['API key']); // Cyrillic а
  assert.deepEqual(cats('\uFF53\uFF4B' + KEY.slice(2)), ['API key']); // full-width sk
  assert.deepEqual(cats('p\u0430ssword = "Tr0ub4dor&3xyz"'), ['Password']);
});

test('ordinary Russian and Hebrew prose is not reported', () => {
  assert.deepEqual(cats('\u041f\u0440\u0438\u0432\u0435\u0442, \u043a\u0430\u043a \u0434\u0435\u043b\u0430? \u042d\u0442\u043e \u043e\u0431\u044b\u0447\u043d\u044b\u0439 \u0442\u0435\u043a\u0441\u0442.'), []);
  assert.deepEqual(cats('\u05e9\u05dc\u05d5\u05dd, \u05d6\u05d4 \u05d8\u05e7\u05e1\u05d8 \u05e8\u05d2\u05d9\u05dc.'), []);
});
