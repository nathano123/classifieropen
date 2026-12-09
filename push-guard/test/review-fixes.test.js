// Install refuses a hooks folder that is not this repository's own, and password labels are not passwords.
import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { scanLine } from '../scan.js';

const CLI = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'cli.js');
const AGENT_VARS = /^(CLAUDECODE|CLAUDE_CODE_|CODEX_|GEMINI_CLI|COPILOT_|CURSOR_|AMP_|AGENT$|OPENCODE|CLINE_|ROO_|GOOSE_|CRUSH|WINDSURF_|AWS_EXECUTION_ENV|AUGMENT_|QWEN_|KILO|JUNIE_|KIRO_|TRAE_|ANTIGRAVITY_|AI_AGENT|PUSH_GUARD)/;

function setup() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'push-guard-hookspath-'));
  const repo = path.join(tmp, 'repo');
  execFileSync('git', ['init', '-q', repo]);
  const env = { ...Object.fromEntries(Object.entries(process.env).filter(([k]) => !AGENT_VARS.test(k))), NO_COLOR: '1', PUSH_GUARD_HOME: path.join(tmp, 'home') };
  const install = (...args) => spawnSync(process.execPath, [CLI, 'install', ...args], { cwd: repo, env, encoding: 'utf8' });
  const hooksPath = (v) => execFileSync('git', ['config', 'core.hooksPath', v], { cwd: repo });
  return { tmp, repo, env, install, hooksPath };
}

test('install: a hooksPath that is not a folder is reported, and nothing is copied or written', () => {
  const { tmp, install, hooksPath } = setup();
  hooksPath('/dev/null');
  const r = install();
  assert.equal(r.status, 1);
  assert.match(r.stderr, /core\.hooksPath is set to \/dev\/null, which is not a folder.*Nothing was installed/);
  assert.doesNotMatch(r.stderr, /EEXIST/);
  assert.ok(!fs.existsSync(path.join(tmp, 'home')), 'the program was not copied');
});

test('install: a hooksPath outside the repository is not written to without --force', () => {
  const { tmp, install, hooksPath } = setup();
  const shared = path.join(tmp, 'team-hooks');
  fs.mkdirSync(shared);
  hooksPath(shared);
  const r = install();
  assert.equal(r.status, 1);
  assert.match(r.stderr, /outside this repository\. Other repositories may use the same folder.*--force/);
  assert.deepEqual(fs.readdirSync(shared), []);
  assert.ok(!fs.existsSync(path.join(tmp, 'home')), 'the program was not copied');
  const forced = install('--force');
  assert.equal(forced.status, 0, forced.stderr);
  assert.ok(fs.existsSync(path.join(shared, 'pre-push')));
});

test('install: a hooksPath inside the repository (husky style) is fine', () => {
  const { repo, install, hooksPath } = setup();
  hooksPath('.husky');
  const r = install();
  assert.equal(r.status, 0, r.stderr);
  assert.ok(fs.existsSync(path.join(repo, '.husky', 'pre-commit')));
});

test('password labels and test results are not passwords; real values still are', () => {
  for (const line of [
    "  password: 'Hardcoded password',",
    '{"label": "Enter your password", "password_field": "Your password here"}',
    'print(bad == 0 ? "ALL \\(n) PASS" : "\\(bad) FAIL")',
    '"PASS": "Xk9!mQ2#"',
  ]) assert.deepEqual(scanLine(line, 'src/a.js'), [], line);
  for (const line of ['DB_PASS=Xk9!mQ2#vL', '{"db_password": "Xk9!mQ2#vL"}', 'smtp_password: Xk9!mQ2#vL']) {
    assert.equal(scanLine(line, 'config.yml').length, 1, line);
  }
});
