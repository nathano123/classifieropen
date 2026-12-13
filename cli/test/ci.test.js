import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const BIN = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'bin.js');
const j = (...p) => p.join('');
const KEY = j('sk-ant-', 'api03-', 'q9Zr4LmT2vXw8KpN6bYcHs1JdF0gRtUe'); // synthetic push-guard:allow

test('ci annotates what a range adds, even when a later commit deletes it, and always exits 0', () => {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'redoubt-ci-'));
  const g = (...a) => execFileSync('git', ['-c', 'core.hooksPath=/dev/null', ...a], { cwd: repo, encoding: 'utf8', stdio: 'pipe' });
  g('init', '-q', '-b', 'main'); g('config', 'user.email', 't@t'); g('config', 'user.name', 't');
  const commit = (msg) => { g('add', '-A'); g('commit', '-qm', msg); };
  fs.writeFileSync(path.join(repo, 'a.js'), 'ok\n'); commit('base');
  fs.writeFileSync(path.join(repo, 'a.js'), `ok\nconst k = "${KEY}";\n`); fs.writeFileSync(path.join(repo, '.env'), 'X=1\n'); commit('add');
  fs.writeFileSync(path.join(repo, 'a.js'), 'ok\n'); fs.rmSync(path.join(repo, '.env')); commit('remove');
  const summary = path.join(repo, 'summary.md');
  const env = { ...process.env, GITHUB_ACTIONS: 'true', GITHUB_STEP_SUMMARY: summary };
  const r = spawnSync(process.execPath, [BIN, 'ci', 'HEAD~2..HEAD'], { cwd: repo, env, encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /^::warning file=a\.js,line=2,title=Redoubt::API key x1 in commit [0-9a-f]{7}$/m);
  assert.match(r.stdout, /^::warning file=\.env,title=Redoubt::Sensitive file x1/m);
  assert.doesNotMatch(r.stdout, /::error/);
  const text = fs.readFileSync(summary, 'utf8');
  assert.match(text, /nothing was blocked/);
  assert.doesNotMatch(r.stdout + r.stderr + text, /q9Zr4L|\*{4}|Anthropic/);
  for (const range of ['nosuch..HEAD', '--output=x', '']) {
    const bad = spawnSync(process.execPath, [BIN, 'ci', range], { cwd: repo, env, encoding: 'utf8' });
    assert.equal(bad.status, 0, range);
    assert.match(bad.stdout, /nothing was checked/);
  }
  assert.equal(fs.existsSync(path.join(repo, 'x')), false);
  fs.rmSync(repo, { recursive: true, force: true });
});

// The composite Action's script and the pre-commit entry, run the way their hosts run them.
const ROOT = path.join(path.dirname(BIN), '..');

test("the Action's script picks the pull request range, annotates, and exits 0 even without a usable range", () => {
  const yml = fs.readFileSync(path.join(ROOT, 'action.yml'), 'utf8');
  assert.match(yml, /using: composite/);
  const script = yml.split('      run: |\n')[1].replace(/^ {8}/gm, '');
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'redoubt-action-'));
  const g = (...a) => execFileSync('git', ['-c', 'core.hooksPath=/dev/null', '-c', 'user.email=t@t', '-c', 'user.name=t', ...a], { cwd: repo, encoding: 'utf8', stdio: 'pipe' }).trim();
  g('init', '-q', '-b', 'main'); g('commit', '-qm', 'base', '--allow-empty');
  const base = g('rev-parse', 'HEAD');
  fs.writeFileSync(path.join(repo, 'k.js'), `const k = "${KEY}";\n`); g('add', '-A'); g('commit', '-qm', 'k');
  const act = (env) => spawnSync('bash', ['-eo', 'pipefail', '-c', script], { cwd: repo, encoding: 'utf8', env: { ...process.env, GITHUB_ACTIONS: 'true', GITHUB_STEP_SUMMARY: '', ACTION_PATH: ROOT, INPUT_RANGE: '', PR_BASE: '', PR_HEAD: '', PUSH_BEFORE: '', PUSH_AFTER: '', DEFAULT_BRANCH: 'main', ...env } });
  const pr = act({ PR_BASE: base, PR_HEAD: g('rev-parse', 'HEAD') });
  assert.equal(pr.status, 0, pr.stderr);
  assert.match(pr.stdout, /^::warning file=k\.js,line=1,title=Redoubt::API key x1/m);
  for (const env of [{}, { PUSH_AFTER: 'f'.repeat(40), PUSH_BEFORE: '0'.repeat(40) }, { ACTION_PATH: '/nowhere', INPUT_RANGE: 'a..b' }]) assert.equal(act(env).status, 0);
  fs.rmSync(repo, { recursive: true, force: true });
});

test('the pre-commit entry reports and exits 0', () => {
  const yml = fs.readFileSync(path.join(ROOT, '.pre-commit-hooks.yaml'), 'utf8');
  const [name, ...args] = /entry: (.+)/.exec(yml)[1].split(' ');
  assert.equal(name, 'redoubt-cli');
  assert.match(yml, /verbose: true/); // pre-commit hides the output of a passing hook otherwise
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'redoubt-pc-'));
  fs.writeFileSync(path.join(dir, 'k.js'), `const k = "${KEY}";\n`);
  const r = spawnSync(process.execPath, [BIN, ...args, 'k.js', 'deleted.js'], { cwd: dir, encoding: 'utf8' });
  assert.equal(r.status, 0);
  assert.match(r.stdout, /k\.js:1 {2}API key {2}x1/);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('ci scans merge commits and a first push from the empty tree', () => {
  const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'redoubt-ci-merge-'));
  const g = (...a) => execFileSync('git', ['-c', 'core.hooksPath=/dev/null', '-c', 'user.email=t@t', '-c', 'user.name=t', ...a], { cwd: repo, encoding: 'utf8', stdio: 'pipe' }).trim();
  const commit = (msg) => { g('add', '-A'); g('commit', '-qm', msg); };
  g('init', '-q', '-b', 'main');
  fs.writeFileSync(path.join(repo, 'a.js'), `const k = "${KEY}";\n`); commit('root with key');
  const root = g('rev-parse', 'HEAD');
  const emptyTree = '4b825dc642cb6eb9a060e54bf8d69288fbee4904';
  const ci = (range) => spawnSync(process.execPath, [BIN, 'ci', range], { cwd: repo, encoding: 'utf8' });
  // First push: range from the empty tree includes the root commit.
  assert.match(ci(`${emptyTree}..HEAD`).stdout, /API key  x1/);
  // Evil merge: the key is added by the merge itself, in no branch commit.
  fs.writeFileSync(path.join(repo, 'a.js'), 'ok\n'); commit('clean');
  g('checkout', '-qb', 'feat'); fs.writeFileSync(path.join(repo, 'b.js'), 'feat\n'); commit('feat');
  g('checkout', '-q', 'main'); fs.writeFileSync(path.join(repo, 'c.js'), 'main\n'); commit('main');
  const beforeMerge = g('rev-parse', 'HEAD');
  execFileSync('git', ['-c', 'core.hooksPath=/dev/null', '-c', 'user.email=t@t', '-c', 'user.name=t', 'merge', '-q', '--no-commit', 'feat'], { cwd: repo, stdio: 'pipe' });
  fs.appendFileSync(path.join(repo, 'a.js'), `const k = "${KEY}";\n`); commit('merge');
  assert.match(ci(`${beforeMerge}..HEAD`).stdout, /API key  x1/);
  assert.equal(root.length, 40);
  fs.rmSync(repo, { recursive: true, force: true });
});
