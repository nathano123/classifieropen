// The Claude Code plugin files: valid JSON, in step with package.json, and the hook command runs the real CLI.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const json = (p) => JSON.parse(fs.readFileSync(path.join(ROOT, p), 'utf8'));
const pkg = json('package.json');
const plugin = json('.claude-plugin/plugin.json');
const market = json('.claude-plugin/marketplace.json');
const hooks = json('hooks/hooks.json').hooks;

test('plugin and marketplace manifests agree with package.json', () => {
  assert.match(plugin.name, /^[a-z0-9]+(-[a-z0-9]+)*$/);
  assert.equal(plugin.version, pkg.version);
  assert.equal(plugin.license, pkg.license);
  assert.deepEqual(plugin.network, { hosts: [] }, 'the plugin declares that it reaches no host');
  const entry = market.plugins.find((p) => p.name === plugin.name);
  assert.ok(entry, 'the marketplace lists the plugin');
  assert.equal(entry.source, './');
  assert.equal(entry.version, pkg.version);
});

test('the hooks cover the same events as init and run the CLI from the plugin root', () => {
  assert.deepEqual(Object.keys(hooks).sort(), ['PostToolUse', 'PreToolUse', 'UserPromptSubmit']);
  for (const groups of Object.values(hooks)) {
    for (const h of groups.flatMap((g) => g.hooks)) {
      assert.equal(h.command, 'node "${CLAUDE_PLUGIN_ROOT}/cli/bin.js" hook');
      assert.ok(h.timeout > 0 && h.timeout <= 30);
    }
  }
  assert.ok(fs.existsSync(path.join(ROOT, 'cli/bin.js')));
});

test('the hook command, run as Claude Code runs it, reports a synthetic key and exits 0', () => {
  const key = ['ghp_', 'Zq8rT2vXw9KpN6bYcHs1', 'JdF0gRtUeAm3Lx7c'].join('');
  const event = JSON.stringify({ hook_event_name: 'UserPromptSubmit', prompt: `use ${key} please` });
  const command = hooks.UserPromptSubmit[0].hooks[0].command;
  const r = spawnSync('sh', ['-c', command], { input: event, env: { ...process.env, CLAUDE_PLUGIN_ROOT: ROOT }, encoding: 'utf8' });
  assert.equal(r.status, 0);
  assert.deepEqual(JSON.parse(r.stdout), { systemMessage: 'Redoubt: 1 sensitive item in this prompt (API key)' });
  assert.ok(!r.stdout.includes(key.slice(4, 14)), 'no part of the value is printed');
});

test('the skill has the frontmatter Claude Code needs, and its commands name real CLI subcommands', () => {
  const md = fs.readFileSync(path.join(ROOT, 'skills/redoubt-scan/SKILL.md'), 'utf8');
  const fm = /^---\n([\s\S]*?)\n---\n/.exec(md);
  assert.ok(fm, 'frontmatter');
  assert.match(fm[1], /^name: redoubt-scan$/m);
  const desc = /^description: (.+)$/m.exec(fm[1]);
  assert.ok(desc && desc[1].length <= 1024);
  for (const m of md.matchAll(/cli\/bin\.js" (\w+)/g)) assert.ok(['scan', 'ci'].includes(m[1]), m[1]);
});
