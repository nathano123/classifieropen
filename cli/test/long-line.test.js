// A named password or Basic credential is a secret on a long line too, minified or not.
// "Possible secret" stays suppressed on minified-looking lines. Synthetic data only.
import test from 'node:test';
import assert from 'node:assert/strict';
import { scanText } from '../presence.js';

const cats = (line) => scanText(line, 'app.js').map((i) => i.category);
const PW = ['Tr0ub4', 'dor&3xyz'].join('');

test('passwords on long lines are found', () => {
  assert.deepEqual(cats(`${'word '.repeat(200)}password = "${PW}"`), ['Password']);
  assert.deepEqual(cats(`{"a":"${'x'.repeat(600)}","password":"${PW}"}`), ['Password']);
  assert.deepEqual(cats(`${'var a=x;'.repeat(100)}password="${PW}";`), ['Password']);
  assert.deepEqual(cats(`${'x '.repeat(3000)}password = "${PW}"`), ['Password']); // past the 5000-char piece cut
});

test('basic credentials on long lines are found', () => {
  const basic = ['dXNlcjpw', 'YXNzd29yZA=='].join('');
  assert.deepEqual(cats(`${'x '.repeat(300)}Authorization: Basic ${basic}`), ['Password']);
});

test('possible secret stays suppressed on minified-looking lines', () => {
  const value = ['Qm9vZ2xl', 'U2VjcmV0', 'S2V5VmFs', 'dWUxMjM0'].join('');
  assert.deepEqual(cats(`${'var a=x;'.repeat(100)}var b="${value}";`), []);
});
