import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { scanLine, checkFileName, addedLinesFromPatch, parseIgnore, catchAllIgnoreRules } from '../scan.js';
import { detectAgent } from '../agent.js';

// The suite may itself run inside a coding agent (it does in Claude Code): strip the agent signals so the person path is
// tested by default, and add them back only where a test says so.
const AGENT_VARS = /^(CLAUDECODE|CLAUDE_CODE_|CODEX_|GEMINI_CLI|COPILOT_|CURSOR_|AMP_|AGENT$|OPENCODE|CLINE_|ROO_|GOOSE_|CRUSH|WINDSURF_|AWS_EXECUTION_ENV|AUGMENT_|QWEN_|KILO|JUNIE_|KIRO_|TRAE_|ANTIGRAVITY_|AI_AGENT|PUSH_GUARD_AGENT|PUSH_GUARD_ALLOW_REASON|PUSH_GUARD)/;
const personEnv = () => Object.fromEntries(Object.entries(process.env).filter(([k]) => !AGENT_VARS.test(k)));

const CLI = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'cli.js');
// Fake keys are assembled at runtime so this test file does not trip the guard itself.
const j = (...p) => p.join('');
const ANTHROPIC = j('sk-ant-', 'api03-', 'q9Zr4LmT2vXw8KpN6bYcHs1JdF0gRtUe');
const GITHUB = j('ghp_', 'Z8x2LmQ4vT9wK1pN6bYcHs3JdF0gRtUeA7');
const AWS_SECRET = j('wJalrXUtnF', 'MI/K7MDENG', '/bPxRfiCYz', 'Q2kd8Lmn4P');

// Free-tier contract: no value, no masked fragment of it, no vendor name.
function assertNoDetail(output, secret) {
  for (let i = 0; i + 6 <= secret.length; i += 3) assert.ok(!output.includes(secret.slice(i, i + 6)), 'part of the value was printed');
  assert.doesNotMatch(output, /\*{3,}|Anthropic|GitHub token/);
}

const blocks = (line, file = 'src/app.js') => scanLine(line, file).filter((r) => r.severity === 'block');

test('vendor keys are found, and the reported value is masked', () => {
  for (const line of [`const key = "${ANTHROPIC}";`, `TOKEN=${GITHUB}`, `aws_secret_access_key = ${AWS_SECRET}`]) {
    const r = blocks(line, 'config/settings.py');
    assert.equal(r.length, 1, line);
    assert.ok(!line.includes(r[0].value), 'value must be masked');
  }
});

test('hardcoded passwords: literals blocked, env lookups and placeholders not', () => {
  assert.equal(blocks(`db.connect(password="Tr0ub4dor&3x")`).length, 1);
  assert.equal(blocks('DB_PASSWORD=Tr0ub4dor3xyz', '.env').length, 1);
  assert.equal(blocks('password = os.environ["DB_PASSWORD"]', 'app.py').length, 0);
  assert.equal(blocks('password: process.env.PW,').length, 0);
  assert.equal(blocks('password = "changeme"').length, 0);
  assert.equal(blocks('password: ${DB_PASSWORD}', 'docker-compose.yml').length, 0);
});

test('documented example keys, allow markers and git hashes are not flagged', () => {
  assert.equal(blocks(j('aws_access_key_id = AKIA', 'IOSFODNN7EXAMPLE')).length, 0);
  assert.equal(blocks(`const k = "${GITHUB}"; // push-guard:allow test fixture`).length, 0);
  assert.equal(scanLine('const sha = "3f786850e387550fdab836ed7e6dc881de23001b";').length, 0);
});

test('random strings assigned to secret-named vars block; elsewhere only warn', () => {
  const rnd = j('Qm9vZ2x', 'lX3Rva2V', 'uX3pYcTk', 'yTHZr');
  assert.equal(blocks(`const apiSecret = "${rnd}";`).length, 1);
  // Under 40 characters, a bare random string needs a secret-like name (an id or a cache key is not one);
  // 40 and over it is still reported, as a warning.
  assert.equal(scanLine(`const cacheKey = "${rnd}";`).length, 0);
  const r = scanLine(`const cacheKey = "${rnd}${rnd}";`);
  assert.equal(r.length, 1);
  assert.equal(r[0].severity, 'warn');
  assert.equal(scanLine(`"integrity": "${rnd}"`, 'package-lock.json').length, 0);
});

test('personal and payment data is out of scope: secrets only', () => {
  assert.equal(scanLine('card = "4111 1111 1111 1111"').length, 0);
  assert.equal(scanLine('contact: someone@example.org').length, 0);
});

test('scan of a synthetic key prints category, count and line, never the value, and exits 0', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'push-guard-scan-'));
  fs.writeFileSync(path.join(dir, 'config.js'), `const a = 1;\nconst key = "${ANTHROPIC}";\n`);
  const r = spawnSync(process.execPath, [CLI, 'scan', 'config.js'], { cwd: dir, env: { ...personEnv(), NO_COLOR: '1' }, encoding: 'utf8' });
  assert.equal(r.status, 0);
  assert.match(r.stderr, /1 sensitive item \(API key 1\)/);
  assert.match(r.stderr, /config\.js:2 {2}API key {2}x1/);
  assertNoDetail(r.stdout + r.stderr, ANTHROPIC);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('a private key is found by its first line, because files are read line by line', () => {
  const header = j('-----BEGIN RSA ', 'PRIVATE KEY-----');
  assert.deepEqual(blocks(header, 'notes.txt').map((r) => r.kind), ['Private key']);
  assert.equal(blocks(j('-----BEGIN PUBLIC ', 'KEY-----'), 'notes.txt').length, 0);
});

test('sensitive file names', () => {
  assert.ok(checkFileName('.env'));
  assert.ok(checkFileName('backend/.env.production'));
  assert.ok(checkFileName('keys/server.pem'));
  assert.ok(checkFileName('.ssh/id_ed25519'));
  assert.equal(checkFileName('.env.example'), null);
  assert.equal(checkFileName('src/env.js'), null);
});

test('patch parsing and ignore globs', () => {
  const patch = 'diff --git a/x.js b/x.js\n+++ b/x.js\n@@ -0,0 +5,2 @@\n+one\n+two\n';
  assert.deepEqual(addedLinesFromPatch(patch).map((l) => [l.file, l.line, l.text]), [['x.js', 5, 'one'], ['x.js', 6, 'two']]);
  const rules = parseIgnore('# comment\ntest/fixtures/\n*.snap\n');
  assert.ok(rules.some((r) => r.test('test/fixtures/keys.js')));
  assert.ok(rules.some((r) => r.test('ui/__snapshots__/a.snap')));
  assert.ok(!rules.some((r) => r.test('src/app.js')));
});

test('end to end: a real git push with a secret is reported and still goes through', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'push-guard-'));
  const g = (cwd, ...args) => execFileSync('git', args, { cwd, encoding: 'utf8', stdio: 'pipe' });
  const remote = path.join(tmp, 'remote.git');
  const repo = path.join(tmp, 'repo');
  g(tmp, 'init', '-q', '--bare', remote);
  g(tmp, 'init', '-q', '-b', 'main', repo);
  g(repo, 'config', 'user.email', 't@t');
  g(repo, 'config', 'user.name', 't');
  g(repo, 'config', 'core.hooksPath', '.git/hooks'); // ignore any global hooksPath on this machine
  g(repo, 'remote', 'add', 'origin', remote);
  const env = { ...personEnv(), NO_COLOR: '1', PUSH_GUARD_HOME: path.join(tmp, 'home') };
  execFileSync(process.execPath, [CLI, 'install', '--push-only'], { cwd: repo, stdio: 'pipe', env });
  assert.ok(fs.existsSync(path.join(tmp, 'home', 'push-guard', 'detectors')), 'program copied out of the checkout');
  assert.match(fs.readFileSync(path.join(repo, '.git', 'hooks', 'pre-push'), 'utf8'), /home\/push-guard\/cli\.js/);
  const push = () => spawnSync('git', ['push', '-q', 'origin', 'main'], { cwd: repo, env, encoding: 'utf8' });

  fs.writeFileSync(path.join(repo, 'app.js'), 'console.log("hi");\n');
  g(repo, 'add', '.');
  g(repo, 'commit', '-qm', 'clean');
  const clean = push();
  assert.equal(clean.status, 0, clean.stderr);
  assert.doesNotMatch(clean.stderr, /push-guard/);

  // Secret added in one commit and deleted in the next: still in history, still reported.
  fs.writeFileSync(path.join(repo, 'app.js'), `const key = "${ANTHROPIC}";\n`);
  g(repo, 'commit', '-qam', 'add key');
  fs.writeFileSync(path.join(repo, 'app.js'), 'const key = process.env.KEY;\n');
  g(repo, 'commit', '-qam', 'remove key');
  const flagged = push();
  assert.equal(flagged.status, 0, 'the push is never stopped');
  assert.match(flagged.stderr, /1 sensitive item \(API key 1\)/);
  assert.match(flagged.stderr, /app\.js:1 {2}API key {2}x1 {2}\(commit [0-9a-f]{7}\)/);
  assertNoDetail(flagged.stderr, ANTHROPIC);
  assert.equal(g(remote, 'rev-parse', 'main'), g(repo, 'rev-parse', 'main'), 'the commits arrived');
  fs.rmSync(tmp, { recursive: true, force: true });
});

test('pre-commit reports a staged secret and lets the commit through; ci annotates and passes', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'push-guard-'));
  const g = (cwd, ...args) => execFileSync('git', args, { cwd, encoding: 'utf8', stdio: 'pipe' });
  const repo = path.join(tmp, 'repo');
  g(tmp, 'init', '-q', '-b', 'main', repo);
  g(repo, 'config', 'user.email', 't@t');
  g(repo, 'config', 'user.name', 't');
  g(repo, 'config', 'core.hooksPath', '.git/hooks');
  const env = { ...personEnv(), NO_COLOR: '1', PUSH_GUARD_HOME: path.join(tmp, 'home') };
  execFileSync(process.execPath, [CLI, 'install'], { cwd: repo, stdio: 'pipe', env });
  const commit = (msg) => spawnSync('git', ['commit', '-qm', msg], { cwd: repo, env, encoding: 'utf8' });

  fs.writeFileSync(path.join(repo, 'a.js'), 'ok\n');
  g(repo, 'add', '.');
  assert.equal(commit('clean').status, 0);

  fs.writeFileSync(path.join(repo, '.env'), 'X=1\n');
  g(repo, 'add', '.');
  const r = commit('env file');
  assert.equal(r.status, 0, 'a .env commit is not stopped');
  assert.match(r.stderr, /\.env {2}Sensitive file {2}x1/);

  fs.writeFileSync(path.join(repo, 'a.js'), `k = "${GITHUB}"\n`);
  g(repo, 'add', '.');
  assert.equal(commit('key').status, 0);
  const summary = path.join(tmp, 'summary.md');
  const ci = spawnSync(process.execPath, [CLI, 'ci', 'HEAD~1..HEAD'], { cwd: repo, env: { ...env, GITHUB_ACTIONS: 'true', GITHUB_STEP_SUMMARY: summary }, encoding: 'utf8' });
  assert.equal(ci.status, 0, 'ci never fails on a finding');
  assert.match(ci.stdout, /^::warning file=a\.js,line=1,title=push-guard::API key x1 in commit [0-9a-f]{7}$/m);
  assert.doesNotMatch(ci.stdout, /::error/);
  assert.match(fs.readFileSync(summary, 'utf8'), /\| API key \| 1 \| a\.js:1 \|/);
  for (const out of [ci.stdout, ci.stderr, fs.readFileSync(summary, 'utf8')]) assertNoDetail(out, GITHUB);
  assert.equal(spawnSync(process.execPath, [CLI, 'ci', 'HEAD..HEAD'], { cwd: repo, env }).status, 0);
  const broken = spawnSync(process.execPath, [CLI, 'ci', 'nosuch..HEAD'], { cwd: repo, env: { ...env, GITHUB_ACTIONS: 'true' }, encoding: 'utf8' });
  assert.equal(broken.status, 0, 'a check that cannot run does not fail the run');
  assert.match(broken.stdout, /^::warning title=push-guard::The check failed/m);
  fs.rmSync(tmp, { recursive: true, force: true });
});


// ---------- agent awareness, activity log, skip-list and token files (2026-11-29, ideas from cachix/secretspec) ----------
test('coding agents are recognised from the variables they set (shared vectors with the Swift copy)', () => {
  const vectors = JSON.parse(fs.readFileSync(new URL('../../agent-detect/agent-vectors.json', import.meta.url), 'utf8'));
  for (const { env, agent } of vectors) assert.equal(detectAgent(env), agent, JSON.stringify(env));
  assert.equal(detectAgent(personEnv()), null, 'the cleaned test environment has no agent');
});

test('a .pushguardignore rule that skips every file is not applied', () => {
  assert.deepEqual(catchAllIgnoreRules('*\n**\n**/*\n/\nsrc/*.js\n*.lock\n# *'), ['*', '**', '**/*', '/']);
  const rules = parseIgnore('*\n**\n*.lock\n');
  assert.ok(!rules.some((r) => r.test('src/app.js')));
  assert.ok(rules.some((r) => r.test('yarn.lock')));
});

test("Claude Code's token file and user settings are blocked like .env", () => {
  assert.ok(checkFileName('dotfiles/.claude/.credentials.json'));
  assert.ok(checkFileName('.claude.json'));
  assert.equal(checkFileName('src/claude.json'), null);
});

function agentRepo() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'push-guard-agent-'));
  const g = (...args) => execFileSync('git', args, { cwd: repo, encoding: 'utf8', stdio: 'pipe' });
  const repo = path.join(tmp, 'repo');
  fs.mkdirSync(repo);
  g('init', '-q', '-b', 'main'); g('config', 'user.email', 't@t'); g('config', 'user.name', 't');
  g('config', 'core.hooksPath', '.git/hooks');
  const home = path.join(tmp, 'home');
  const base = { ...personEnv(), NO_COLOR: '1', PUSH_GUARD_HOME: home };
  execFileSync(process.execPath, [CLI, 'install'], { cwd: repo, stdio: 'pipe', env: base });
  const commit = (file, text, env) => { fs.writeFileSync(path.join(repo, file), text); g('add', file); return spawnSync('git', ['commit', '-qm', file], { cwd: repo, env: { ...base, ...env }, encoding: 'utf8' }); };
  const logLines = () => { try { return fs.readFileSync(path.join(home, 'logs', 'push-guard.jsonl'), 'utf8').trim().split('\n').map((l) => JSON.parse(l)); } catch { return []; } };
  return { tmp, repo, home, commit, logLines };
}

test('what was reported is logged with the agent that was running, without any value or file name', () => {
  const { tmp, home, commit, logLines } = agentRepo();
  const byAgent = commit('a.js', `const k = "${ANTHROPIC}";\n`, { CLAUDECODE: '1' });
  assert.equal(byAgent.status, 0, byAgent.stderr);
  const person = commit('b.js', `const k = "${GITHUB}";\n`, {});
  assert.equal(person.status, 0, person.stderr);
  const entries = logLines();
  assert.deepEqual(entries.map((e) => [e.outcome, e.agent, e.items]), [['reported', 'claude-code', { 'API key': 1 }], ['reported', null, { 'API key': 1 }]]);
  const raw = fs.readFileSync(path.join(home, 'logs', 'push-guard.jsonl'), 'utf8');
  assert.ok(!raw.includes(ANTHROPIC.slice(8, 20)) && !raw.includes(GITHUB.slice(4, 16)), 'no value in the log');
  assert.ok(!raw.includes('a.js') && !/Anthropic|GitHub/.test(raw), 'no file name or vendor in the log');
  assert.equal(fs.statSync(path.join(home, 'logs', 'push-guard.jsonl')).mode & 0o777, 0o600);
  assert.equal(fs.statSync(path.join(home, 'logs')).mode & 0o777, 0o700);
  fs.rmSync(tmp, { recursive: true, force: true });
});

test('while an agent is running, a push-guard:allow that hides a secret is shown and counted', () => {
  const { tmp, commit, logLines } = agentRepo();
  const marked = `const k = "${ANTHROPIC}"; // push-guard` + ':allow\n';
  const person = commit('m.js', marked, {});
  assert.equal(person.status, 0); assert.doesNotMatch(person.stderr, /sensitive item/);
  const agent = commit('n.js', marked.replace('const k', 'const k2'), { CLAUDECODE: '1' });
  assert.equal(agent.status, 0);
  assert.match(agent.stderr, /n\.js:1 {2}API key {2}x1/);
  assert.match(agent.stderr, /1 of these on a line marked push-guard:allow while an AI coding agent was running/);
  assertNoDetail(agent.stderr, ANTHROPIC);
  assert.equal(logLines().at(-1).allowMarkedByAgent, 1);
  fs.rmSync(tmp, { recursive: true, force: true });
});

test('changing .pushguardignore is shown, for a person and for an agent', () => {
  const { tmp, commit, logLines } = agentRepo();
  const person = commit('.pushguardignore', 'fixtures/\n', {});
  assert.equal(person.status, 0); assert.match(person.stderr, /\.pushguardignore \(the list of skipped files\) changed/);
  const agent = commit('.pushguardignore', 'fixtures/\nsrc/\n', { CLAUDECODE: '1' });
  assert.equal(agent.status, 0); assert.match(agent.stderr, /list of skipped files\) changed/);
  assert.deepEqual([logLines().at(-1).agent, logLines().at(-1).skipListChanged], ['claude-code', true]);
  const catchAll = commit('.pushguardignore', '*\n', {});
  assert.match(catchAll.stderr, /would skip every file; not applied/);
  fs.rmSync(tmp, { recursive: true, force: true });
});

test('check-agent-tokens reports a count and a location, never values, and does not fail', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'claude-cfg-'));
  const file = path.join(dir, '.credentials.json');
  const run = () => spawnSync(process.execPath, [CLI, 'check-agent-tokens'], { env: { ...personEnv(), NO_COLOR: '1', CLAUDE_CONFIG_DIR: dir }, encoding: 'utf8' });
  assert.equal(run().status, 0, 'no file: fine');
  const secret = j('tok', 'en-not-real-', 'Zq81Lm');
  fs.writeFileSync(file, JSON.stringify({ mcpOAuth: { a: { accessToken: secret }, b: { accessToken: secret } } }), { mode: 0o644 });
  fs.chmodSync(file, 0o644);
  const r = run();
  assert.equal(r.status, 0, 'a finding never fails');
  assert.match(r.stderr, /2 sensitive items \(Access token 2\)/);
  assert.ok(r.stderr.includes(file));
  assert.ok(!r.stderr.includes(secret));
  fs.rmSync(dir, { recursive: true, force: true });
});
