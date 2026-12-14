// "Possible secret" reads context: a random-looking value named as an id or hash is not reported,
// while the same value bare, or named as a secret, still is. Synthetic data only.
import test from 'node:test';
import assert from 'node:assert/strict';
import { scanText } from '../presence.js';

const VALUE = ['Qm9vZ2xl', 'U2VjcmV0', 'S2V5VmFs', 'dWUxMjM0'].join('');
const cats = (line) => scanText(line, 'app.js').map((i) => i.category);

test('id and hash names silence possible secret, in snake_case, camelCase and kebab-case', () => {
  for (const line of [
    `user_id = "${VALUE}"`,
    `requestId: "${VALUE}"`,
    `build_id="${VALUE}"`,
    `build-id: "${VALUE}"`,
    `{"session_id": "${VALUE}"}`,
    `hash = "${VALUE}"`,
    `etag: "${VALUE}"`,
    `checksum="${VALUE}"`,
  ]) assert.deepEqual(cats(line), [], line);
});

test('bare values of 40+ characters and secret-named values are still reported; a short bare one needs a name', () => {
  // Policy (0.1.4): under 40 characters a bare random string is usually an id, so it needs a secret-like word next to it.
  assert.deepEqual(cats(VALUE), []);
  assert.deepEqual(cats(VALUE + VALUE.slice(0, 12)), ['Possible secret']);
  assert.deepEqual(cats(`the token is ${VALUE}`), ['Possible secret']);
  assert.deepEqual(cats(`Authorization: Bearer ${VALUE}`), ['Possible secret']);
  assert.deepEqual(cats(`api_key = "${VALUE}"`), ['API key']);
  assert.deepEqual(cats(`secret_id = "${VALUE}"`), ['Possible secret']);
  assert.deepEqual(cats(`access_token_id = "${VALUE}"`), ['Possible secret']);
});

test('a value containing a hash-like word does not silence itself', () => {
  const tricky = ['Ab3Hash', 'Xy9QwErTy', 'UiOpAsDf', 'GhJkLzXc', 'Vb7NmQwPo2Rt'].join(''); // 41 characters
  assert.deepEqual(cats(tricky), ['Possible secret']);
  assert.deepEqual(cats(`the token is ${tricky.slice(0, 30)}`), ['Possible secret']);
});
