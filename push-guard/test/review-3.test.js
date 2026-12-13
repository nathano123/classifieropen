// Stress review of the long-line / prefilter / vendor-format round: secret-named values that are identifiers, header
// names or messages are not secrets; vendor formats keep their vendor name; Mailgun and WooCommerce need context;
// merging main into a branch does not re-report main. Every key-shaped value is built at run time.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { scanLine } from '../scan.js';
import { scanText } from '../../cli/presence.js';

let counter = 0;
const rnd = (set, n) => {
  let out = '';
  while (out.length < n) for (const b of createHash('sha256').update(`review-3:${counter++}`).digest()) if (out.length < n) out += set[b % set.length];
  return out;
};
const LOW = 'abcdefghijklmnopqrstuvwxyz', HEX = '0123456789abcdef', ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' + LOW + '0123456789';
const j = (...p) => p.join('');
const cats = (line, file) => scanText(line, file).map((i) => i.category);
const kinds = (line, file) => scanLine(line, file).map((f) => f.kind);

test('secret-named keys holding identifiers, header names, labels or messages are not reported', () => {
  for (const [line, file] of [
    ["const ACCESS_TOKEN_KEY = 'access_token';", 'app.js'],
    ["apiKeyHeader: 'x-goog-api-key',", 'app.js'],
    ['token_endpoint_auth_method: "client_secret_basic"', 'oidc.yaml'],
    ['"token_expired": "Your session token has expired. Please sign in again.",', 'en.json'],
    ['secret_manager_project: "my-gcp-project-prod"', 'config.yaml'],
    ['api_key_header = "X-API-KEY-V2"', 'config.toml'],
    ['access_token_cookie: "__Host-access-token"', 'config.yaml'],
    ['credentials: "same-origin-strict"', 'cfg.yaml'],
    ['TOKEN_PREFIX = "Bearer realm=api"', 'auth.py'],
    ['secret_store: "aws-secrets-manager"', 'values.yaml'],
    ["export const NEXT_REVALIDATE_TOKEN_HEADER = 'x-next-revalidate-tag-token';", 'constants.js'],
    ["var ReactPropTypesSecret = 'SECRET_DO_NOT_PASS_THIS_OR_YOU_WILL_BE_FIRED';", 'lib.js'],
    ['"Unexpected_token_expected_1179": "Nieoczekiwany token. Oczekiwano znaku „{”.",', 'diagnosticMessages.json'],
    ['Unexpected_token_expected_1179: diag(1179, 1, "Unexpected_token_expected_1179", "Unexpected token. \'{\' expected."),', 'tsc.js'],
  ]) assert.deepEqual(cats(line, file), [], line);
});

test('secret-named literals are reported, as a password-like secret or as an API key by name', () => {
  assert.deepEqual(cats(`SESSION_SECRET="keyboard-cat-${rnd('0123456789', 5)}"`, '.env'), ['Password']);
  assert.deepEqual(cats(`client_secret: "${rnd(LOW + '0123456789', 20)}"`, 'app.yaml'), ['Password']);
  assert.deepEqual(cats(`const API_KEY = '${rnd(HEX, 32)}';`, 'app.js'), ['API key']);
  assert.deepEqual(cats(`token: "${rnd(ALNUM, 24)}"`, 'config.yaml'), ['API key']);
});

test('a vendor-format value under a secret-like name keeps its vendor rule', () => {
  const ghp = j('gh', 'p_') + rnd(ALNUM, 36);
  const k = kinds(`GH_TOKEN: ${ghp}`, 'ci.yml');
  assert.equal(k.length, 1);
  assert.doesNotMatch(k[0], /^Hardcoded/);
});

test('Mailgun and WooCommerce keys need their name or a key name on the line', () => {
  const mg = j('key', '-') + rnd(HEX, 32), wc = j('c', 's_') + rnd(HEX, 40);
  assert.deepEqual(cats(`const k = \`cache-key-${rnd(HEX, 32)}\`;`, 'cache.js'), []);
  assert.deepEqual(cats(`redis.get("session:${mg}")`, 'cache.js'), []);
  assert.deepEqual(cats(`id: ${wc}`, 'x.yaml'), []);
  assert.deepEqual(cats(`MAILGUN_API_KEY=${mg}`, '.env'), ['API key']);
  assert.deepEqual(cats(`the mailgun key is ${mg}`, ''), ['API key']);
  assert.deepEqual(cats(`WC_CONSUMER_SECRET=${wc}`, '.env'), ['API key']);
});

test('minified code: PWD is the working directory and a label value is not a password', () => {
  const pad = 'var a=1;'.repeat(60);
  assert.deepEqual(cats(`!function(){var a={USER:"web_user",LOGNAME:"web_user",PATH:"/",PWD:"/",HOME:"/home/web_user"};${pad}}`, 'x.wasm.js'), []);
  assert.deepEqual(cats(`!function(e){var t={password:"Password",confirmPassword:"Confirm password"};${pad}}`, 'bundle.min.js'), []);
  assert.deepEqual(cats(`{"users":[{"password":"${rnd(ALNUM, 12)}!"}]}${' '.repeat(2)}${pad}`, 'seed.json'), ['Password']);
});

test('HTTP public-key pins are not reported', () => {
  const pin = () => rnd(ALNUM + '+/', 43) + '=';
  assert.deepEqual(cats(`Public-Key-Pins: max-age=0; pin-sha256="${pin()}"; pin-sha256="${pin()}"`, 'https.d.ts'), []);
});

test('merging main into a branch does not re-report main; a merge that adds a secret is reported', () => {
  const BIN = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', '..', 'cli', 'bin.js');
  const PG = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'cli.js');
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'redoubt-merge-'));
  const g = (...a) => execFileSync('git', ['-c', 'core.hooksPath=/dev/null', '-c', 'user.email=t@t', '-c', 'user.name=t', ...a], { cwd: repo, encoding: 'utf8', stdio: 'pipe' }).trim();
  const commit = (msg) => { g('add', '-A'); g('commit', '-qm', msg); };
  const conn = () => `const db = "postgres://svc:${rnd(ALNUM, 14)}@db.internal/app";\n`;
  g('init', '-q', '-b', 'main');
  fs.writeFileSync(path.join(repo, 'a.txt'), 'root\n'); commit('root');
  g('checkout', '-qb', 'feature'); fs.writeFileSync(path.join(repo, 'f.js'), 'feature\n'); commit('feature');
  g('checkout', '-q', 'main'); fs.writeFileSync(path.join(repo, 'm.js'), conn()); commit('main adds a connection string');
  g('checkout', '-q', 'feature'); g('merge', '-q', '--no-edit', 'main');
  for (const cmd of [[BIN, 'ci'], [PG, 'ci']]) {
    const r = spawnSync(process.execPath, [...cmd, 'main..feature'], { cwd: repo, encoding: 'utf8' });
    assert.doesNotMatch(r.stdout + r.stderr, /Connection string/, cmd.join(' '));
  }
  g('checkout', '-q', '-b', 'evil', 'main~1'); fs.writeFileSync(path.join(repo, 'e.txt'), 'e\n'); commit('e');
  g('merge', '-q', '--no-commit', 'main'); fs.writeFileSync(path.join(repo, 'evil.js'), conn()); commit('evil merge');
  const merge = g('rev-parse', '--short=7', 'HEAD');
  for (const cmd of [[BIN, 'ci'], [PG, 'ci']]) {
    const r = spawnSync(process.execPath, [...cmd, 'main..evil'], { cwd: repo, encoding: 'utf8' });
    assert.match(r.stdout + r.stderr, new RegExp(`evil\\.js:1 {2}Connection string {2}x1 {2}\\(commit ${merge}\\)`), cmd.join(' '));
  }
  fs.rmSync(repo, { recursive: true, force: true });
});

test('push-guard/cli.js stays executable', { skip: process.platform === 'win32' }, () => {
  const mode = execFileSync('git', ['ls-files', '-s', 'push-guard/cli.js'], { cwd: path.join(path.dirname(fileURLToPath(import.meta.url)), '..', '..'), encoding: 'utf8' });
  assert.match(mode, /^100755 /);
});
