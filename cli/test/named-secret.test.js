// A secret-named key with a plain literal value is reported even when the value does not
// look random. Names about a secret (id, url, path, hint) and ordinary key names are not.
// Synthetic data only.
import test from 'node:test';
import assert from 'node:assert/strict';
import { scanText } from '../presence.js';

const cats = (line) => scanText(line, 'app.js').map((i) => i.category);
const VALUE = ['Tr0ub4', 'dor&3xyz'].join('');

test('secret-named keys with literal values are found', () => {
  // Named as an API key or token: API key. Named as another secret (client secret, signing key): a password-like secret.
  for (const name of ['api_key', 'apiKey', 'token', 'access_token', 'bearer_token']) {
    assert.deepEqual(cats(`${name} = "${VALUE}"`), ['API key'], name);
  }
  for (const name of ['secret_key', 'private_key', 'credential', 'encryption_key', 'signing_key', 'master_key', 'client_secret']) {
    assert.deepEqual(cats(`${name} = "${VALUE}"`), ['Password'], name);
  }
  // A value made only of words is a name or a message under these keys (it is a passphrase only under a password key).
  assert.deepEqual(cats('api_key = "correct-horse-battery"'), []);
  assert.deepEqual(cats('password = "correct-horse-battery-9"'), ['Password']);
});

test('names about a secret, and ordinary keys, are not reported', () => {
  for (const line of [
    'token_type = "bearer"',
    'api_key_id = "Ab3dEf6hIjKlMnOp"',
    'secret_name = "prod-db-credentials"',
    'private_key_path = "/home/user/.ssh/id_rsa"',
    'cache_key = "user-profile-v2-12345"',
    'sort_key = "created_at_desc_01"',
    'api_key = process.env.API_KEY',
    'api_key = "your-api-key-here"',
    'token = "short"',
    'monkey = "banana-banana-123"',
  ]) assert.deepEqual(cats(line), [], line);
});
