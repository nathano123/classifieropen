// Tests for the quote-trim rewrite, the vendor formats and key/value password typing, and the placeholder filter.
// Every key-shaped value is generated at run time from a fixed seed, so this file holds no secret-like literal.
import test from 'node:test';
import assert from 'node:assert/strict';
import { scanLine, trimValue } from '../scan.js';
import { detectSecrets, isPlaceholderKey } from '../detectors/secrets.js';

let seed = 0x5eed;
const rand = () => ((seed = (seed * 1103515245 + 12345) >>> 0) / 2 ** 32);
const pick = (chars, n) => Array.from({ length: n }, () => chars[Math.floor(rand() * chars.length)]).join('');
const UP = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', LOW = 'abcdefghijklmnopqrstuvwxyz', DIG = '0123456789', HEX = '0123456789abcdef';
const ALNUM = UP + LOW + DIG;
const b64 = (s) => Buffer.from(s).toString('base64');
const pw = () => `${pick(UP, 2)}${pick(LOW, 5)}!${pick(DIG, 3)}`;
const kinds = (line, file = 'src/app.js') => scanLine(line, file).map((r) => r.kind);

// ---------- B1: the trim is linear and behaves like the regex it replaced ----------
const OLD_TRIM = /^["'`]+|["'`,;)\]}]+$/g;

test('trimValue gives the same result as the old regex', () => {
  for (let i = 0; i < 20000; i++) {
    const s = pick('"\'`,;)]}a1 ', Math.floor(rand() * 12));
    assert.equal(trimValue(s), s.replace(OLD_TRIM, ''), JSON.stringify(s));
  }
});

test('trimValue is linear on a long run of quotes and brackets', () => {
  const s = '"\'`,;)]}'.repeat(25000); // 200k characters: the old regex took seconds here
  const t = performance.now();
  assert.equal(trimValue(s), '');
  assert.ok(performance.now() - t < 1000, 'trim took too long'); // the old regex: ~1.7 s at 50k, quadratic
});

// ---------- S2: vendor formats ----------
test('AWS STS, Databricks, DigitalOcean and PyPI tokens are found', () => {
  const values = {
    'AWS temporary access key': 'ASIA' + pick(UP + '234567', 16),
    'Databricks token': 'dapi' + pick(HEX, 32),
    'DigitalOcean token': 'dop_v1_' + pick(HEX, 64),
    'PyPI token': 'pypi-' + pick(ALNUM + '_-', 90),
  };
  for (const [kind, v] of Object.entries(values)) {
    for (const line of [v, `token = "${v}"`, `see ${v} here`, `{"value": "${v}"}`]) assert.deepEqual(kinds(line), [kind], line);
  }
});

test('look-alikes and placeholders of the new formats are not', () => {
  for (const line of [
    `region = ASIA_PACIFIC_${pick(UP, 6)}`, 'ASIA' + 'X'.repeat(16), 'ASIA' + 'ABCD'.repeat(4),
    'dapi' + '0'.repeat(32), `dapi${pick(LOW, 8)} client`, 'dop_v1_' + 'a'.repeat(64), `dop_v1_${pick(HEX, 12)}`,
    `pypi-${pick(LOW, 8)}-${pick(LOW, 6)}`, 'pypi-' + 'your-token-here-'.repeat(6),
  ]) assert.deepEqual(kinds(line), [], line);
});

// ---------- S2: password and Basic-auth key/value typing ----------
test('password keys type their value in JSON, YAML and .env', () => {
  for (const line of [
    `{"db_password": "${pw()}"}`, `{"adminPassword": "${pw()}", "port": 5432}`, `smtp_password: ${pw()}`,
    `DB_PASSWORD_B64=${b64(pw())}`, `export REDIS_PASS=${pw()}`,
  ]) assert.ok(kinds(line, 'config.yml').some((k) => /password/i.test(k)), line);
  // .env style with a bare value counts in any file
  assert.ok(kinds(`DB_PASSWORD_B64=${b64(pw())}`, '').length > 0);
});

test('password keys that do not hold a password, and values that are not one, are not flagged', () => {
  for (const line of [
    `{"password_hint": "your ${pick(LOW, 6)} colour"}`, '{"db_password": "${DB_PASSWORD}"}', '{"password": "changeme"}',
    'password_min_length: 12', `password_reset_url: https://${pick(LOW, 6)}.example.com/reset`,
    '{"password": "wrong-password"}', 'const opts = { password: userInput };', 'password: process.env.DB_PASSWORD',
  ]) assert.deepEqual(kinds(line), [], line);
});

test('Basic-auth credentials are found under an auth key or after "Basic"', () => {
  const cred = () => b64(`${pick(LOW, 6)}:${pw()}`);
  for (const line of [`{"Authorization": "Basic ${cred()}"}`, `basic_auth: ${cred()}`, `curl -H "Authorization: Basic ${cred()}" https://x.test`]) {
    assert.deepEqual(kinds(line), ['Basic auth password'], line);
  }
  for (const line of [`{"Authorization": "Bearer ${pick(LOW, 8)}"}`, 'auth: oauth2', `Basic ${b64('no colon here')}`, `basic_auth: ${b64('user:changeme')}`]) {
    assert.deepEqual(kinds(line), [], line);
  }
});

// ---------- S3: documentation placeholders ----------
test('documentation placeholders are not keys', () => {
  const placeholders = ['ghp_' + 'A'.repeat(36), 'ghp_' + '0'.repeat(36), 'xoxb-' + 'your-bot-token-here', 'sk_live_' + '0'.repeat(24), 'AKIA' + 'IOSFODNN7' + 'EXAMPLE'];
  for (const p of placeholders) {
    assert.ok(isPlaceholderKey(p), p);
    assert.deepEqual(detectSecrets(p).filter((f) => f.confidence === 'high'), [], p);
    assert.deepEqual(kinds(`key = "${p}"`), [], p);
  }
});

test('real-shaped keys are still keys', () => {
  for (const k of ['ghp_' + pick(ALNUM, 36), 'xoxb-' + pick(DIG, 12) + '-' + pick(ALNUM, 24), 'sk_live_' + pick(ALNUM, 24), 'AKIA' + pick(UP + '234567', 16)]) {
    assert.ok(!isPlaceholderKey(k), k);
    assert.ok(kinds(`key = "${k}"`).length > 0, k);
  }
});
