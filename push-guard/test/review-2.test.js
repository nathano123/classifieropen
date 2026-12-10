// Second outside review: passphrases and PASS= are found, labels are not; letters-only sk- keys; SRI hashes; Twilio
// and Azure. Every key-shaped value is built at run time.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { scanLine } from '../scan.js';
import { scanText } from '../../cli/presence.js';

let counter = 0; // deterministic, well-mixed synthetic characters
const rnd = (set, n) => {
  let out = '';
  while (out.length < n) for (const b of createHash('sha256').update(`review-2:${counter++}`).digest()) if (out.length < n) out += set[b % set.length];
  return out;
};
const UP = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', LOW = 'abcdefghijklmnopqrstuvwxyz', HEX = '0123456789abcdef';
const cats = (line, path = 'config.yml') => scanText(line, path).map((i) => i.category);
const kinds = (line, path = 'config.yml') => scanLine(line, path).map((f) => f.kind);

test('a passphrase that contains the word "password" is still a password; labels are not', () => {
  assert.deepEqual(kinds('password = "my password is correcthorsebatterystaple"', 'app.py'), ['Hardcoded password']);
  for (const label of ['Hardcoded password', 'Enter your password', 'Your password here', 'Confirm new password:', 'Wrong password']) {
    assert.deepEqual(kinds(`password: "${label}"`, 'src/a.js'), [], label);
  }
});

test('PASS= in .env or shell is a password; "PASS": "FAIL" is still not', () => {
  const pw = `${rnd(UP, 2)}${rnd(LOW, 5)}!${rnd(HEX, 3)}`;
  assert.deepEqual(kinds(`PASS=${pw}`, '.env.local'), ['Hardcoded password']);
  assert.deepEqual(kinds(`export PASS=${pw}`, 'deploy.sh'), ['Hardcoded password']);
  assert.deepEqual(kinds('"PASS": "FAIL!x9"', 'src/a.js'), []);
  assert.deepEqual(kinds('print(bad == 0 ? "ALL \\(n) PASS" : "\\(bad) FAIL")', 'a.swift'), []);
});

test('a letters-only bare sk- key with random case is found; CamelCase class names are not', () => {
  let body;
  do body = rnd(UP + LOW, 40); while ((body.match(/[A-Z]/g) || []).length < 12);
  assert.deepEqual(cats(`key = ${['sk', body].join('-')}`), ['API key']);
  for (const cls of ['ProductCardTitleLargeVariantPrimary', 'navigationbarcontainerwrapperouter']) {
    assert.deepEqual(cats(`<div class="${['sk', cls].join('-')}">`, 'a.html'), [], cls);
  }
});

test('subresource-integrity hashes are not possible secrets; a random string next to one still is', () => {
  // Real digests: sha512 of synthetic content, in base64, as npm and browsers write them.
  const sris = Array.from({ length: 40 }, (_, i) => `sha512-${createHash('sha512').update(`package ${i}`).digest('base64')}`);
  for (const sri of sris) {
    assert.deepEqual(cats(`"integrity": "${sri}"`, 'deps.json'), [], sri);
    assert.deepEqual(cats(`<script src="a.js" integrity="${sri}"></script>`, 'index.html'), [], sri);
  }
  const sri = sris[0];
  let tok;
  do tok = rnd(UP + LOW + '0123456789', 32); while (!/\d.*\d/.test(tok) || !/[a-z]/.test(tok) || !/[A-Z]/.test(tok));
  assert.deepEqual(cats(`"integrity": "${sri}", "token": "${tok}"`, 'deps.json'), ['Possible secret']);
});

test('Twilio API keys and Azure storage keys are found', () => {
  assert.deepEqual(kinds(`TWILIO_KEY=${['S', 'K'].join('')}${rnd(HEX, 32)}`), ['Twilio API key']);
  const conn = `DefaultEndpointsProtocol=https;AccountName=acme;AccountKey=${rnd(UP + LOW + '0123456789+/', 86)}==;EndpointSuffix=core.windows.net`;
  assert.deepEqual(kinds(conn, 'appsettings.json'), ['Azure storage key']);
});

// Stress review of the branch.
test('CamelCase made of short words is not an sk- key either', () => {
  for (const cls of ['ThisIsAVeryLongCamelCaseClassName', 'IAmATeapotHandlerForTheRequestNow', 'MyHTTPServerConfigurationIsReady']) {
    assert.deepEqual(cats(`<div class="${['sk', cls].join('-')}">`, 'a.html'), [], cls);
  }
});

test('only an exact-length digest after sha512- is skipped: a padded blob is still a possible secret', () => {
  let tok;
  do tok = rnd(UP + LOW + '0123456789', 60); while (!/\d.*\d/.test(tok) || !/[a-z]/.test(tok) || !/[A-Z]/.test(tok));
  assert.deepEqual(cats(`"integrity": "sha512-${tok}"`, 'deps.json'), ['Possible secret']);
});

test('a Twilio account SID is an identifier, not a secret; the key next to it still is', () => {
  for (let i = 0; i < 50; i++) assert.deepEqual(cats(`TWILIO_ACCOUNT_SID=AC${rnd(HEX, 32)}`), []);
  const sid = `AC${rnd(HEX, 32)}`;
  assert.deepEqual(cats(`TWILIO_ACCOUNT_SID=${sid} TWILIO_KEY=${['S', 'K'].join('')}${rnd(HEX, 32)}`), ['API key']);
});

test('AccountKey with spaces around = is found', () => {
  assert.deepEqual(kinds(`AccountKey = ${rnd(UP + LOW + '0123456789+/', 86)}==`, 'settings.ini'), ['Azure storage key']);
});
