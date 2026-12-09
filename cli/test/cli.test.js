import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { scanText } from '../presence.js';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const BIN = path.join(ROOT, 'cli', 'bin.js');
// Synthetic values, assembled at run time so no key-shaped literal is committed.
const j = (...p) => p.join('');
const KEY = j('sk-ant-', 'api03-', 'q9Zr4LmT2vXw8KpN6bYcHs1JdF0gRtUe'); // synthetic push-guard:allow
const EMAIL = j('dana.levi', '@', 'client-firm.test'); // synthetic push-guard:allow
const tmpdir = () => fs.mkdtempSync(path.join(os.tmpdir(), 'redoubt-cli-'));
const run = (args, opts = {}) => spawnSync(process.execPath, [BIN, ...args], { encoding: 'utf8', ...opts });

// Free-tier contract: no value and no fragment of it, no mask, no vendor name, no score.
function assertNoDetail(output, ...secrets) {
  for (const s of secrets) for (let i = 0; i + 6 <= s.length; i += 3) assert.ok(!output.includes(s.slice(i, i + 6)), `part of a value was printed: ${output}`);
  assert.doesNotMatch(output, /\*{3,}|Anthropic|confidence|high|medium/i);
}

test('scan prints category, count and file:line, never the value, and exits 0', () => {
  const dir = tmpdir();
  fs.writeFileSync(path.join(dir, 'config.js'), `const a = 1;\nconst key = "${KEY}";\n// ask ${EMAIL} or ${EMAIL}\n`);
  const r = run(['scan', 'config.js'], { cwd: dir });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /^Redoubt: 3 sensitive items \(API key 1, Email address 2\)$/m);
  assert.match(r.stdout, /^ {2}config\.js:2 {2}API key {2}x1$/m);
  assert.match(r.stdout, /^ {2}config\.js:3 {2}Email address {2}x2$/m);
  assertNoDetail(r.stdout + r.stderr, KEY, EMAIL);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('scan walks folders, reads stdin, and says what it did not scan', () => {
  const dir = tmpdir();
  fs.mkdirSync(path.join(dir, 'src'));
  fs.mkdirSync(path.join(dir, 'node_modules'));
  fs.writeFileSync(path.join(dir, 'src', '.env'), `KEY=${KEY}\n`);
  fs.writeFileSync(path.join(dir, 'node_modules', 'x.js'), `k="${KEY}"\n`);
  fs.writeFileSync(path.join(dir, 'blob.bin'), Buffer.from([0, 1, 2]));
  const r = run(['scan', '.'], { cwd: dir });
  assert.equal(r.status, 0);
  assert.match(r.stdout, /src\/\.env {2}Sensitive file {2}x1/);
  assert.match(r.stdout, /src\/\.env:1 {2}API key {2}x1/);
  assert.doesNotMatch(r.stdout, /node_modules/);
  assert.match(r.stdout, /Not scanned: 1 binary\./);
  const piped = run(['scan', '-'], { cwd: dir, input: `hello\n${KEY}\n` });
  assert.equal(piped.status, 0);
  assert.match(piped.stdout, /\(input\):2 {2}API key {2}x1/);
  assertNoDetail(r.stdout + piped.stdout, KEY);
  assert.equal(run(['scan', 'nope.txt'], { cwd: dir }).status, 2, 'a mistyped path is a usage error');
  assert.equal(run(['scan', '--never-fail', 'nope.txt'], { cwd: dir }).status, 0);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('long lines are scanned whole, including values on a piece boundary', () => {
  const line = 'x '.repeat(1995) + KEY + ' ' + 'y '.repeat(6000) + EMAIL;
  assert.deepEqual(scanText(line).map((i) => i.category).sort(), ['API key', 'Email address']);
});

test('addresses that are not a person are not reported; the allow marker is honoured', () => {
  assert.equal(scanText('git clone git@github.com:a/b.git\nicon@2x.png\nnoreply@vendor.test').length, 0);
  assert.equal(scanText(`${EMAIL} // push-guard` + ':allow').length, 0);
});

test('hostile input stays fast', () => {
  const t = Date.now();
  scanText('a'.repeat(300000) + '@' + 'b.'.repeat(100000) + '\n' + 'password '.repeat(20000) + '\n' + 'a.'.repeat(100000) + '@');
  assert.ok(Date.now() - t < 5000, `took ${Date.now() - t} ms`);
});

// ---------- the published package ----------
const packed = () => JSON.parse(execFileSync('npm', ['pack', '--dry-run', '--json'], { cwd: ROOT, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }))[0].files.map((f) => f.path).sort();

test('the package holds only the intended files, with no dependencies and no install scripts', () => {
  const allowed = /^(package\.json|README\.md|LICENSE|CHANGELOG\.md|docs\/(BENCHMARKS|LIMITATIONS)\.md|cli\/[a-z]+\.js|push-guard\/(scan|categories)\.js|push-guard\/detectors\/[a-z]+\.js|chunked-detect\/chunks\.mjs)$/;
  const files = packed();
  assert.deepEqual(files.filter((f) => !allowed.test(f)), []);
  assert.ok(files.includes('cli/bin.js'));
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  assert.equal(pkg.name, 'redoubt-cli');
  assert.equal(pkg.dependencies, undefined);
  for (const s of ['preinstall', 'install', 'postinstall', 'prepare']) assert.equal(pkg.scripts[s], undefined, s);
});

const NETWORK = /\bfetch\s*\(|XMLHttpRequest|\bWebSocket\b|EventSource|sendBeacon|(from\s*|import\s*\(\s*|require\s*\(\s*)['"](node:)?(http|https|http2|net|tls|dgram|dns|undici)(\/[a-z]+)?['"]/;

test('no code that ships (package, hooks, Action) can make a network call', () => {
  const guard = ['cli.js', 'scan.js', 'agent.js', 'categories.js', 'detectors/secrets.js', 'detectors/util.js'].map((f) => `push-guard/${f}`);
  const code = [...new Set([...packed().filter((f) => /\.m?js$/.test(f)), ...guard])];
  assert.ok(code.length >= 12);
  for (const f of code) assert.doesNotMatch(fs.readFileSync(path.join(ROOT, f), 'utf8'), NETWORK, f);
  for (const f of ['action.yml', 'push-guard/action.yml']) {
    if (fs.existsSync(path.join(ROOT, f))) assert.doesNotMatch(fs.readFileSync(path.join(ROOT, f), 'utf8'), /\b(curl|wget|npx|npm install)\b/, f);
  }
  // The pattern itself has to be able to fail.
  for (const bad of ["await fetch('x')", "import https from 'node:https'", "require('net')", 'new XMLHttpRequest()']) assert.match(bad, NETWORK);
});

test('at run time, scan, hook and init open no connection', () => {
  const dir = tmpdir();
  const trap = path.join(dir, 'trap.cjs');
  fs.writeFileSync(trap, `const boom = () => { require('fs').appendFileSync(${JSON.stringify(path.join(dir, 'called'))}, 'x'); throw new Error('network'); };
for (const [m, names] of [['net', ['connect', 'createConnection']], ['tls', ['connect']], ['http', ['request', 'get']], ['https', ['request', 'get']], ['dns', ['lookup', 'resolve']], ['dgram', ['createSocket']]]) for (const n of names) require(m)[n] = boom;
require('net').Socket.prototype.connect = boom;
globalThis.fetch = boom;\n`);
  fs.writeFileSync(path.join(dir, 'a.txt'), `${KEY}\n`);
  const env = { ...process.env, NODE_OPTIONS: `--require ${JSON.stringify(trap)}` };
  for (const [args, input] of [[['scan', 'a.txt']], [['hook'], JSON.stringify({ hook_event_name: 'UserPromptSubmit', prompt: KEY })], [['init', '--dir', dir]], [['init', '--remove', '--dir', dir]]]) {
    assert.equal(run(args, { cwd: dir, env, input }).status, 0, args.join(' '));
  }
  assert.equal(fs.existsSync(path.join(dir, 'called')), false);
  fs.rmSync(dir, { recursive: true, force: true });
});
