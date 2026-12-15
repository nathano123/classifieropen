// PostToolUse: what a tool returned. Reports after the result has already reached the agent; categories and counts
// only; the dedupe state holds tool_use_id and categories, never a value; any failure exits 0 and says nothing
// misleading. Synthetic data only, values built at run time.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const BIN = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'bin.js');
const j = (...p) => p.join('');
const KEY = j('sk-ant-', 'api03-', 'q9Zr4LmT2vXw8KpN6bYcHs1JdF0gRtUe'); // synthetic push-guard:allow
const EMAIL = j('dana.levi', '@', 'client-firm.test'); // synthetic push-guard:allow
const stateDir = () => fs.mkdtempSync(path.join(os.tmpdir(), 'redoubt-state-'));
const hook = (event, dir, extraEnv = {}) => spawnSync(process.execPath, [BIN, 'hook'], { input: JSON.stringify(event), env: { ...process.env, REDOUBT_HOOK_STATE_DIR: dir, ...extraEnv }, encoding: 'utf8' });
const readResult = (filePath, content) => ({ type: 'text', file: { filePath, content, numLines: content.split('\n').length, startLine: 1, totalLines: content.split('\n').length } });

test('a tool result holding a key is reported after the fact, as one line with categories only', () => {
  const dir = stateDir();
  const r = hook({ hook_event_name: 'PostToolUse', session_id: 's1', tool_use_id: 'toolu_1', tool_name: 'Read', tool_input: { file_path: '/p/src/config.js' }, tool_response: readResult('/p/src/config.js', `const k = "${KEY}";\n// owner ${EMAIL}\n`) }, dir);
  assert.equal(r.status, 0);
  const out = JSON.parse(r.stdout);
  assert.deepEqual(Object.keys(out), ['systemMessage']); // no decision, no additionalContext
  assert.equal(out.systemMessage, 'Redoubt: 2 sensitive items in what Read returned (API key, Email address). The agent has already received it; nothing was stopped.');
  assert.doesNotMatch(r.stdout + r.stderr, /q9Zr4L|dana\.levi/);
});

test('a result that only echoes the input (Write, Edit) is not reported again', () => {
  const dir = stateDir();
  const content = `const k = "${KEY}";\n`;
  const r = hook({ hook_event_name: 'PostToolUse', session_id: 's1', tool_use_id: 'toolu_2', tool_name: 'Write', tool_input: { file_path: '/p/a.js', content }, tool_response: { type: 'create', filePath: '/p/a.js', content } }, dir);
  assert.equal(r.status, 0);
  assert.equal(r.stdout, '');
});

test('dedupe: a category the input already showed is not repeated; a new one is; the state holds no values', () => {
  const dir = stateDir();
  const pre = hook({ hook_event_name: 'PreToolUse', session_id: 's1', tool_use_id: 'toolu_3', tool_name: 'Bash', tool_input: { command: `curl -H "x-api-key: ${KEY}" https://api.internal/echo` } }, dir);
  assert.match(JSON.parse(pre.stdout).systemMessage, /API key/);
  const stateFiles = fs.readdirSync(dir);
  assert.equal(stateFiles.length, 1);
  const state = fs.readFileSync(path.join(dir, stateFiles[0]), 'utf8');
  assert.deepEqual(JSON.parse(state), { 's1:toolu_3': ['API key'] });
  assert.equal(fs.statSync(path.join(dir, stateFiles[0])).mode & 0o777, 0o600);
  const same = hook({ hook_event_name: 'PostToolUse', session_id: 's1', tool_use_id: 'toolu_3', tool_name: 'Bash', tool_input: { command: 'x' }, tool_response: { stdout: `echo: ${KEY}`, stderr: '' } }, dir);
  assert.equal(same.stdout, '');
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(dir, stateFiles[0]), 'utf8')), {}); // used once, then dropped
  hook({ hook_event_name: 'PreToolUse', session_id: 's1', tool_use_id: 'toolu_4', tool_name: 'Bash', tool_input: { command: `echo ${KEY}` } }, dir);
  const more = hook({ hook_event_name: 'PostToolUse', session_id: 's1', tool_use_id: 'toolu_4', tool_name: 'Bash', tool_input: { command: 'x' }, tool_response: { stdout: `${KEY} sent by ${EMAIL}`, stderr: '' } }, dir);
  assert.match(JSON.parse(more.stdout).systemMessage, /^Redoubt: 2 sensitive items in what Bash returned \(API key, Email address\)/);
});

test('fails open: no state folder, bad JSON, a huge or odd result', () => {
  const missing = path.join(os.tmpdir(), 'redoubt-no-such-dir', 'x');
  const r = hook({ hook_event_name: 'PostToolUse', tool_use_id: 'toolu_5', tool_name: 'Read', tool_input: {}, tool_response: readResult('/p/x', `k ${KEY}`) }, missing);
  assert.equal(r.status, 0);
  assert.match(JSON.parse(r.stdout).systemMessage, /API key/);
  const bad = spawnSync(process.execPath, [BIN, 'hook'], { input: '{"hook_event_name":"PostToolUse",', encoding: 'utf8' });
  assert.equal(bad.status, 0);
  assert.match(bad.stdout, /could not be checked\. It was not stopped/);
  for (const tool_response of [null, 42, [], { nested: { deep: [[['ok']]] } }, 'plain text, nothing here']) {
    const o = hook({ hook_event_name: 'PostToolUse', tool_use_id: 'toolu_6', tool_name: 'X', tool_input: null, tool_response }, stateDir());
    assert.equal(o.status, 0);
    assert.equal(o.stdout, '');
  }
  const weird = hook({ hook_event_name: 'PostToolUse', tool_use_id: 'toolu_7', tool_name: '\u001b[2Jevil name', tool_input: {}, tool_response: `k ${KEY}` }, stateDir());
  assert.match(JSON.parse(weird.stdout).systemMessage, /in what tool returned/);
});

test('end to end: init in a scratch project, the agent reads a synthetic .env, and --remove takes it all out', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'redoubt-e2e-'));
  const env = path.join(dir, '.env');
  const dotenv = `ANTHROPIC_API_KEY=${KEY}\nDB_PASSWORD=${j('Tr0ub4', 'dor&3xyz')}\nADMIN_EMAIL=${EMAIL}\n`;
  fs.writeFileSync(env, dotenv);
  assert.equal(spawnSync(process.execPath, [BIN, 'init'], { cwd: dir, encoding: 'utf8' }).status, 0);
  const settings = JSON.parse(fs.readFileSync(path.join(dir, '.claude', 'settings.json'), 'utf8'));
  assert.deepEqual(Object.keys(settings.hooks).sort(), ['PostToolUse', 'PreToolUse', 'UserPromptSubmit']);
  const run = (event, input) => spawnSync('sh', ['-c', settings.hooks[event][0].hooks[0].command], { cwd: dir, env: { ...process.env, CLAUDE_PROJECT_DIR: dir, REDOUBT_HOOK_STATE_DIR: dir }, input: JSON.stringify(input), encoding: 'utf8' });
  const call = { session_id: 'e2e', tool_use_id: 'toolu_e2e', tool_name: 'Read', tool_input: { file_path: env } };
  const pre = run('PreToolUse', { hook_event_name: 'PreToolUse', ...call });
  assert.equal(JSON.parse(pre.stdout).systemMessage, 'Redoubt: 1 sensitive item in this call (Sensitive file)');
  const post = run('PostToolUse', { hook_event_name: 'PostToolUse', ...call, tool_response: readResult(env, dotenv) });
  assert.equal(post.status, 0);
  assert.equal(JSON.parse(post.stdout).systemMessage, 'Redoubt: 3 sensitive items in what Read returned (API key, Password, Email address). The agent has already received it; nothing was stopped.');
  assert.doesNotMatch(pre.stdout + post.stdout + post.stderr, /q9Zr4L|Tr0ub4|dana\.levi/);
  assert.equal(spawnSync(process.execPath, [BIN, 'init', '--remove'], { cwd: dir, encoding: 'utf8' }).status, 0);
  assert.equal(fs.existsSync(path.join(dir, '.claude', 'settings.json')), false);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('init again on a project set up before PostToolUse existed adds it; --remove takes every entry out', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'redoubt-upgrade-'));
  const claude = path.join(dir, '.claude');
  fs.mkdirSync(claude);
  fs.writeFileSync(path.join(claude, 'settings.json'), '{ "model": "opus" }\n');
  assert.equal(spawnSync(process.execPath, [BIN, 'init'], { cwd: dir, encoding: 'utf8' }).status, 0);
  const file = path.join(claude, 'settings.json');
  const old = JSON.parse(fs.readFileSync(file, 'utf8'));
  delete old.hooks.PostToolUse; // as an older version wrote it
  fs.writeFileSync(file, JSON.stringify(old, null, 2) + '\n');
  assert.equal(spawnSync(process.execPath, [BIN, 'init'], { cwd: dir, encoding: 'utf8' }).status, 0);
  assert.deepEqual(Object.keys(JSON.parse(fs.readFileSync(file, 'utf8')).hooks).sort(), ['PostToolUse', 'PreToolUse', 'UserPromptSubmit']);
  assert.equal(spawnSync(process.execPath, [BIN, 'init', '--remove'], { cwd: dir, encoding: 'utf8' }).status, 0);
  const after = JSON.parse(fs.readFileSync(file, 'utf8'));
  assert.equal(after.hooks, undefined);
  assert.equal(after.model, 'opus');
  fs.rmSync(dir, { recursive: true, force: true });
});
