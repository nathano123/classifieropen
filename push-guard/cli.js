#!/usr/bin/env node
// push-guard: shows when API keys, passwords or secret files are about to leave the developer's machine. It only
// reports: it never stops a commit, a push or a CI run (blocking is part of the full Redoubt product). Three layers,
// same detection rules:
//   pre-commit  - looks at what is being committed (before it is in history)
//   pre-push    - looks at every commit about to be pushed (GitHub, GitLab, any remote)
//   ci          - looks at a pull request's commits in CI (GitHub Action), for people without the hooks
//
//   push-guard install [--global] [--push-only]
//   push-guard uninstall [--global]
//   push-guard scan [--staged] [files...]
//   push-guard ci <base>..<head>
//   push-guard check-agent-tokens     (is Claude Code's token file on this machine readable by others?)
//
// Output is a category, a count and a location; never a value. Skip a line with `push-guard:allow`, paths with
// globs in .pushguardignore, or the whole check with PUSH_GUARD=off. What was reported (categories and counts only)
// goes to ~/.push-guard/logs/push-guard.jsonl, with the AI coding agent that was running, if one was (agent.js).

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { scanLine, addedLinesFromPatch, checkFileName, parseIgnore, catchAllIgnoreRules, ALLOW_MARKER } from './scan.js';
import { detectAgent } from './agent.js';
import { categoryOf, countByCategory, groupItems, formatRow, plural, printable, summaryText, annotation, stepSummary } from './categories.js';

const PKG_DIR = path.dirname(fileURLToPath(import.meta.url));
const MARK = '# push-guard';
const ZERO = /^0+$/;
const MAX_COMMITS = 1000;
const color = process.stderr.isTTY && !process.env.NO_COLOR;
const c = (code, s) => (color ? `\x1b[${code}m${s}\x1b[0m` : s);
const log = (s = '') => process.stderr.write(s + '\n');

// Where installs live. A copy (not this checkout) so switching branches or
// deleting the repo the guard came from never switches the guard off.
const guardHome = () => process.env.PUSH_GUARD_HOME || path.join(os.homedir(), '.push-guard');
const installedPkgDir = () => path.join(guardHome(), 'push-guard');
const globalHooksDir = () => path.join(guardHome(), 'hooks');

function git(args, opts = {}) {
  return execFileSync('git', args, { encoding: 'utf8', maxBuffer: 512 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'], ...opts });
}
function gitOk(args) {
  try { git(args); return true; } catch { return false; }
}
function repoRoot() {
  try { return git(['rev-parse', '--show-toplevel']).trim(); } catch { return null; }
}
function loadIgnore(root) {
  let content;
  try { content = fs.readFileSync(path.join(root, '.pushguardignore'), 'utf8'); } catch { return []; }
  const all = catchAllIgnoreRules(content);
  if (all.length) log(c('33', `push-guard: .pushguardignore rule${all.length > 1 ? 's' : ''} ${all.map((r) => `"${r}"`).join(', ')} would skip every file; not applied. List the paths to skip instead.`));
  return parseIgnore(content);
}
const ignored = (rules, file) => rules.some((re) => re.test(file));
const mode = () => (process.env.PUSH_GUARD || '').toLowerCase(); // 'off' skips the check

// ---------- scanning ----------
const MARKER_ALL = new RegExp(ALLOW_MARKER.source, 'gi');
function scanAdded(lines, rules, commit, seen, findings, { agent = null } = {}) {
  for (const { file, line, text } of lines) {
    if (ignored(rules, file)) continue;
    // While an agent is running, a "push-guard:allow" that hides a secret is shown, not silently skipped: an agent can
    // add the marker itself. It stays a warning (it does not stop the push), and the activity log counts it.
    if (agent && ALLOW_MARKER.test(text)) {
      const hidden = scanLine(text.replace(MARKER_ALL, ''), file).filter((r) => r.severity === 'block');
      if (hidden.length && !seen.has(`${file}|${line}|marker`)) {
        seen.add(`${file}|${line}|marker`);
        findings.push({ ...hidden[0], severity: 'warn', kind: `Marked push-guard:allow (${hidden[0].kind}), pushed by an agent`, file, line, commit, marker: true });
      }
      continue;
    }
    for (const r of scanLine(text, file)) {
      const key = `${file}|${r.kind}|${r.value}`;
      if (seen.has(key)) continue;
      seen.add(key);
      findings.push({ ...r, file, line, commit });
    }
  }
}

function scanFileNames(files, rules, commit, seen, findings, { agent = null, changed = true } = {}) {
  for (const file of files) {
    // a change to the repo's own skip list is shown whatever it says (it could be skipping itself); an agent that
    // changes it must give a reason, like any other skip
    if (changed && /(^|\/)\.pushguardignore$/.test(file) && !seen.has(`${file}|ignore`)) {
      seen.add(`${file}|ignore`);
      findings.push({ severity: agent ? 'block' : 'warn', kind: 'Changed the list of files push-guard skips (.pushguardignore)', value: '', file, line: null, commit });
    }
    if (!file || ignored(rules, file)) continue;
    const why = checkFileName(file);
    if (!why) continue;
    const key = `${file}|file`;
    if (seen.has(key)) continue;
    seen.add(key);
    findings.push({ severity: 'block', kind: `Sensitive file: ${why}`, value: '', file, line: null, commit });
  }
}

function commitsToPush(remote, localSha, remoteSha) {
  if (!ZERO.test(remoteSha) && gitOk(['cat-file', '-e', `${remoteSha}^{commit}`])) {
    return git(['rev-list', `${remoteSha}..${localSha}`]).split('\n').filter(Boolean);
  }
  // New branch (or remote commit unknown locally): everything not already on the remote.
  return git(['rev-list', localSha, '--not', remote ? `--remotes=${remote}` : '--remotes']).split('\n').filter(Boolean);
}

// One commit's diff. A merge commit is diffed with --remerge-diff (git 2.36+): only what the merge changed compared
// with git's own automatic merge, so a clean merge shows nothing and merging main into a branch does not re-report
// main's changes. Older git: a merge commit shows nothing.
let remergeDiff = true;
function showCommit(sha, args) {
  if (remergeDiff) { try { return git(['show', '--remerge-diff', ...args, sha]); } catch { remergeDiff = false; } }
  const merge = git(['rev-list', '--parents', '-n', '1', sha]).trim().split(' ').length > 2;
  return merge ? '' : git(['show', ...args, sha]);
}

function scanCommits(commits, rules, opts = {}) {
  const seen = new Set();
  const findings = [];
  for (const sha of commits.slice(0, MAX_COMMITS)) {
    const patch = showCommit(sha, ['--format=', '--unified=0', '--no-color', '--no-ext-diff', '--no-renames', '--diff-filter=AM']);
    scanAdded(addedLinesFromPatch(patch), rules, sha.slice(0, 7), seen, findings, opts);
    const names = showCommit(sha, ['--format=', '--name-only', '--no-renames', '--diff-filter=AM']).split('\n');
    scanFileNames(names, rules, sha.slice(0, 7), seen, findings, opts);
  }
  return findings;
}

function scanStaged(rules, opts = {}) {
  const seen = new Set();
  const findings = [];
  const patch = git(['diff', '--cached', '--unified=0', '--no-color', '--no-ext-diff', '--no-renames', '--diff-filter=AM']);
  scanAdded(addedLinesFromPatch(patch), rules, null, seen, findings, opts);
  scanFileNames(git(['diff', '--cached', '--name-only', '--no-renames', '--diff-filter=AM']).split('\n'), rules, null, seen, findings, opts);
  return findings;
}

// ---------- reporting ----------
// A finding keeps its detector detail only inside this file; what leaves is {category, file, line, commit}.
const toItem = (f) => ({ category: categoryOf(f.kind), file: f.file, line: f.line, commit: f.commit });
const isSkipListChange = (f) => /\.pushguardignore\)$/.test(f.kind);

function report(findings, context) {
  const items = findings.filter((f) => !isSkipListChange(f)).map(toItem);
  if (!findings.length) return items;
  log();
  log(c('1', `push-guard: ${items.length ? c('33', plural(items.length, 'sensitive item')) + ` (${summaryText(items)})` : 'no sensitive items'} ${context}`));
  for (const row of groupItems(items)) log(formatRow(row));
  const marked = findings.filter((f) => f.marker).length;
  if (marked) log(`  ${marked} of these on a line marked push-guard:allow while an AI coding agent was running.`);
  for (const f of findings.filter(isSkipListChange)) log(`  note: ${printable(f.file)} (the list of skipped files) changed.`);
  if (items.length) log(c('2', 'Reported only, nothing was stopped. False alarm? Add "push-guard:allow" on that line or list the path in .pushguardignore.'));
  log();
  return items;
}

// ---------- activity log ----------
// What the guard reported, never what it found: categories and counts, the repo's folder name and who acted (person or
// the detected agent). Owner-only file in an owner-only folder under ~/.push-guard (set by the user, not by a repo: a
// cloned repo cannot turn it off), capped at 1 MiB with one older file kept. PUSH_GUARD_LOG=off turns it off. A log
// that cannot be written never gets in the way.
const LOG_CAP = 1024 * 1024;
const activityLogPath = () => path.join(guardHome(), 'logs', 'push-guard.jsonl');
function record(entry) {
  if (/^(off|0|false|no)$/i.test(process.env.PUSH_GUARD_LOG || '')) return;
  try {
    const file = activityLogPath();
    fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    fs.chmodSync(path.dirname(file), 0o700);
    try { if (fs.statSync(file).size > LOG_CAP) fs.renameSync(file, file + '.1'); } catch {}
    const fd = fs.openSync(file, 'a', 0o600);
    try { fs.fchmodSync(fd, 0o600); fs.writeSync(fd, JSON.stringify({ v: 2, ts: new Date().toISOString(), ...entry }) + '\n'); } finally { fs.closeSync(fd); }
  } catch {}
}

// Shared ending for the local hooks: report, note it in the log, and always let git carry on.
function observe(findings, { context, action, agent = null, root = null }) {
  const items = report(findings, context);
  if (findings.length) {
    record({ action, repo: root ? path.basename(root) : null, outcome: 'reported', agent, items: countByCategory(items),
      allowMarkedByAgent: findings.filter((f) => f.marker).length, skipListChanged: findings.some(isSkipListChange) });
  }
  return 0;
}

// ---------- commands ----------
function cmdPrePush(remote) {
  if (mode() === 'off' || mode() === '0') return 0;
  const root = repoRoot();
  if (!root) return 0;
  const rules = loadIgnore(root);
  const input = fs.readFileSync(0, 'utf8');
  const commits = new Set();
  for (const ln of input.split('\n')) {
    const [, localSha, , remoteSha] = ln.trim().split(/\s+/);
    if (!localSha || ZERO.test(localSha)) continue; // branch deletion
    for (const sha of commitsToPush(remote, localSha, remoteSha || '0')) commits.add(sha);
  }
  if (!commits.size) return 0;
  const list = [...commits];
  const agent = detectAgent();
  const findings = scanCommits(list, rules, { agent });
  if (list.length > MAX_COMMITS) log(c('33', `push-guard: only the newest ${MAX_COMMITS} of ${list.length} commits were checked.`));
  return observe(findings, {
    context: `in the ${list.length} commit${list.length > 1 ? 's' : ''} you're pushing to ${remote || 'the remote'}`,
    action: 'push',
    agent,
    root,
  });
}

function cmdPreCommit() {
  if (mode() === 'off' || mode() === '0') return 0;
  const root = repoRoot();
  if (!root) return 0;
  const agent = detectAgent();
  return observe(scanStaged(loadIgnore(root), { agent }), { context: 'in what you are committing', action: 'commit', agent, root });
}

// CI: look at the commits of a range, annotate and summarise. Never fails the run over a finding or its own error.
function cmdCi(range) {
  const root = repoRoot();
  if (!root || !range || range.startsWith('-')) { log('Usage: push-guard ci <base>..<head>'); return 2; }
  const commits = git(['rev-list', range, '--']).split('\n').filter(Boolean);
  const findings = scanCommits(commits, loadIgnore(root));
  const items = report(findings, `in ${plural(commits.length, 'commit')} (${range})`);
  if (process.env.GITHUB_ACTIONS) {
    for (const row of groupItems(items)) process.stdout.write(annotation(row, 'push-guard') + '\n');
    if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, stepSummary('push-guard', items));
  }
  if (!findings.length) log(`push-guard: no secrets found by the rules in ${plural(commits.length, 'commit')}.`);
  return 0;
}

function cmdScan(args) {
  const root = repoRoot() || process.cwd();
  const rules = loadIgnore(root);
  let findings;
  if (args.includes('--staged')) {
    findings = scanStaged(rules);
  } else {
    const seen = new Set();
    findings = [];
    let files = args.filter((a) => !a.startsWith('--'));
    if (!files.length) files = repoRoot() ? git(['ls-files'], { cwd: root }).split('\n').filter(Boolean).map((f) => path.join(root, f)) : [];
    for (const abs of files) {
      const rel = path.relative(root, path.resolve(abs)) || abs;
      if (ignored(rules, rel)) continue;
      let st;
      try { st = fs.statSync(abs); } catch { continue; }
      if (!st.isFile()) continue;
      scanFileNames([rel], rules, null, seen, findings, { changed: false });
      if (st.size > 2 * 1024 * 1024) continue;
      const buf = fs.readFileSync(abs);
      if (buf.includes(0)) continue; // binary
      const lines = buf.toString('utf8').split('\n').map((text, i) => ({ file: rel, line: i + 1, text }));
      scanAdded(lines, rules, null, seen, findings);
    }
  }
  report(findings, 'found');
  if (!findings.length) log('push-guard: no secrets found by the rules.');
  return 0;
}

// ---------- agent token files on this machine ----------
// Claude Code stores its sign-in and MCP OAuth tokens in .credentials.json in plain text on Linux and Windows (on macOS
// in the Keychain, falling back to the file). Reports how many tokens the file holds, never a value.
function cmdCheckAgentTokens() {
  const dir = process.env.CLAUDE_CONFIG_DIR || path.join(os.homedir(), '.claude');
  const file = path.join(dir, '.credentials.json');
  if (!fs.existsSync(file)) { log(`push-guard: no ${printable(file)}.`); return 0; }
  let count = 0;
  try {
    const j = JSON.parse(fs.readFileSync(file, 'utf8'));
    count = (j && typeof j.mcpOAuth === 'object' && j.mcpOAuth ? Object.keys(j.mcpOAuth).length : 0) + (j && (j.claudeAiOauth || j.oauthAccount) ? 1 : 0);
  } catch { log(`push-guard: ${printable(file)} could not be read; not checked.`); return 0; }
  if (!count) { log(`push-guard: no sensitive items found in ${printable(file)}.`); return 0; }
  log(`push-guard: ${plural(count, 'sensitive item')} (Access token ${count})`);
  log(formatRow({ category: 'Access token', file, line: null, commit: null, count }));
  return 0;
}

// ---------- install ----------
// Copy the package to ~/.push-guard/push-guard (skipped when already running from there).
function installPackageCopy() {
  const dest = installedPkgDir();
  if (path.resolve(PKG_DIR) === path.resolve(dest)) return dest;
  const tmp = `${dest}.tmp-${process.pid}`;
  fs.rmSync(tmp, { recursive: true, force: true });
  fs.mkdirSync(tmp, { recursive: true });
  for (const name of ['cli.js', 'scan.js', 'agent.js', 'categories.js', 'package.json', 'README.md', 'action.yml', 'detectors']) {
    const src = path.join(PKG_DIR, name);
    if (fs.existsSync(src)) fs.cpSync(src, path.join(tmp, name), { recursive: true });
  }
  fs.rmSync(dest, { recursive: true, force: true });
  fs.renameSync(tmp, dest);
  return dest;
}

function hookScript(hookName, sub, { chainLocal }) {
  const cli = path.join(installedPkgDir(), 'cli.js');
  const readsStdin = hookName === 'pre-push';
  // The check only reports, so even a crash of node must not stop git ("|| true"). The repo's own hooks below keep their say.
  const run = readsStdin ? `printf '%s\\n' "$input" | "$NODE" "${cli}" ${sub} "$@" || true` : `"$NODE" "${cli}" ${sub} "$@" || true`;
  const chainCmd = (h) => (readsStdin ? `printf '%s\\n' "$input" | "${h}" "$@" || exit 1` : `"${h}" "$@" || exit 1`);
  return `#!/bin/sh
${MARK} ${hookName}
${readsStdin ? 'input=$(cat)\n' : ''}NODE="${process.execPath}"
[ -x "$NODE" ] || NODE=$(command -v node)
if [ -n "$NODE" ] && [ -f "${cli}" ]; then
  ${run}
else
  echo "push-guard: node or ${cli} not found, ${hookName} NOT checked. Reinstall: npx push-guard install --global" >&2
fi
${chainLocal
    ? `# Also run the repository's own ${hookName} hook, if it has one.
local_hook="$(git rev-parse --git-common-dir)/hooks/${hookName}"
if [ -x "$local_hook" ]; then ${chainCmd('$local_hook')}; fi`
    : `if [ -x "$0.local" ]; then ${chainCmd('$0.local')}; fi`}
exit 0
`;
}

// Hooks a global core.hooksPath would otherwise switch off in every repo.
const PASSTHROUGH_HOOKS = ['applypatch-msg', 'pre-applypatch', 'post-applypatch', 'pre-merge-commit',
  'prepare-commit-msg', 'commit-msg', 'post-commit', 'pre-rebase', 'post-checkout', 'post-merge', 'post-rewrite',
  'reference-transaction', 'push-to-checkout', 'pre-auto-gc', 'fsmonitor-watchman', 'sendemail-validate', 'post-index-change'];

function guardHooks(args) {
  return args.includes('--push-only') ? [['pre-push', 'pre-push']] : [['pre-push', 'pre-push'], ['pre-commit', 'pre-commit']];
}

// Where a per-repo install would write, and whether that is safe. git puts hooks wherever core.hooksPath says, which
// can be a folder shared by every repository (a global or team setting) or not a folder at all (/dev/null turns hooks
// off). -> { dir } or { problem }
function repoHooksTarget(root, force) {
  const dir = path.resolve(root, git(['rev-parse', '--git-path', 'hooks'], { cwd: root }).trim());
  let configured = '';
  try { configured = git(['config', '--get', 'core.hooksPath'], { cwd: root }).trim(); } catch {}
  if (!configured) return { dir };
  if (dir === globalHooksDir()) return { problem: 'push-guard is already installed for every repository (--global). Nothing to do.', ok: true };
  if (fs.existsSync(dir) && !fs.statSync(dir).isDirectory()) {
    return { problem: `core.hooksPath is set to ${printable(configured)}, which is not a folder, so git runs no hooks in this repository. Nothing was installed.` };
  }
  const gitDir = path.resolve(root, git(['rev-parse', '--git-common-dir'], { cwd: root }).trim());
  const inside = (d, parent) => d === parent || d.startsWith(parent + path.sep);
  if (!force && !inside(dir, root) && !inside(dir, gitDir)) {
    return { problem: `core.hooksPath is set to ${printable(configured)}, outside this repository. Other repositories may use the same folder, so installing there would change them too. Nothing was installed. Re-run with --force to install there anyway, or use --global.` };
  }
  return { dir };
}

function cmdInstall(args) {
  const global = args.includes('--global');
  const hooks = guardHooks(args);
  let target = null;
  if (!global) {
    const root = repoRoot();
    if (!root) { log('Not inside a git repository. Use --global to install for every repo.'); return 1; }
    target = repoHooksTarget(root, args.includes('--force'));
    if (target.problem) { log(`push-guard: ${target.problem}`); return target.ok ? 0 : 1; }
  } else {
    let current = '';
    try { current = git(['config', '--global', 'core.hooksPath']).trim(); } catch {}
    if (current && path.resolve(current.replace(/^~/, os.homedir())) !== globalHooksDir() && !args.includes('--force')) {
      log(`push-guard: core.hooksPath is already set globally to ${printable(current)}. Nothing was installed. Re-run with --force to replace it.`);
      return 1;
    }
  }
  const pkg = installPackageCopy();
  if (global) {
    const dir = globalHooksDir();
    fs.rmSync(dir, { recursive: true, force: true });
    fs.mkdirSync(dir, { recursive: true });
    const guarded = new Set(hooks.map(([h]) => h));
    for (const [hook, sub] of hooks) fs.writeFileSync(path.join(dir, hook), hookScript(hook, sub, { chainLocal: true }), { mode: 0o755 });
    for (const name of [...PASSTHROUGH_HOOKS, 'pre-commit', 'pre-push'].filter((h) => !guarded.has(h))) {
      fs.writeFileSync(path.join(dir, name), `#!/bin/sh\n${MARK} passthrough\nh="$(git rev-parse --git-common-dir)/hooks/${name}"\n[ -x "$h" ] && exec "$h" "$@"\nexit 0\n`, { mode: 0o755 });
    }
    git(['config', '--global', 'core.hooksPath', dir]);
    log(`push-guard installed for every repository on this machine (${[...guarded].join(' + ')} checks).`);
    log(`  program: ${pkg}`);
    log(`  hooks:   ${dir} (git config --global core.hooksPath)`);
    log('Each repo\'s own hooks in .git/hooks still run. Repos that set their own core.hooksPath (e.g. husky) are not covered;');
    log(`in those, add to their pre-push hook:  node "${path.join(pkg, 'cli.js')}" pre-push "$@"`);
    return 0;
  }
  const hooksDir = target.dir;
  fs.mkdirSync(hooksDir, { recursive: true });
  for (const [hook, sub] of hooks) {
    const file = path.join(hooksDir, hook);
    if (fs.existsSync(file) && !fs.readFileSync(file, 'utf8').includes(MARK)) {
      fs.renameSync(file, file + '.local');
      log(`Existing ${hook} hook kept as ${file}.local and still runs after the scan.`);
    }
    fs.writeFileSync(file, hookScript(hook, sub, { chainLocal: false }), { mode: 0o755 });
  }
  log(`push-guard installed in ${hooksDir} (${hooks.map(([h]) => h).join(' + ')}). Program: ${pkg}`);
  return 0;
}

function cmdUninstall(args) {
  if (args.includes('--global')) {
    const dir = globalHooksDir();
    let current = '';
    try { current = git(['config', '--global', 'core.hooksPath']).trim(); } catch {}
    if (current && path.resolve(current) === dir) git(['config', '--global', '--unset', 'core.hooksPath']);
    fs.rmSync(dir, { recursive: true, force: true });
    log('Removed the global push-guard hooks. (The program copy in ' + installedPkgDir() + ' is left for per-repo installs.)');
    return 0;
  }
  const root = repoRoot();
  if (!root) return 1;
  const hooksDir = path.resolve(root, git(['rev-parse', '--git-path', 'hooks'], { cwd: root }).trim());
  for (const hook of ['pre-push', 'pre-commit']) {
    const file = path.join(hooksDir, hook);
    if (fs.existsSync(file) && fs.readFileSync(file, 'utf8').includes(MARK)) {
      fs.rmSync(file);
      if (fs.existsSync(file + '.local')) fs.renameSync(file + '.local', file);
    }
  }
  log('Removed push-guard hooks from this repository.');
  return 0;
}

const [cmd, ...rest] = process.argv.slice(2);
let code;
try {
  if (cmd === 'pre-push') code = cmdPrePush(rest[0]);
  else if (cmd === 'pre-commit') code = cmdPreCommit();
  else if (cmd === 'ci') code = cmdCi(rest[0]);
  else if (cmd === 'scan') code = cmdScan(rest);
  else if (cmd === 'install') code = cmdInstall(rest);
  else if (cmd === 'uninstall') code = cmdUninstall(rest);
  else if (cmd === 'check-agent-tokens') code = cmdCheckAgentTokens();
  else {
    log('Usage: push-guard install [--global] [--push-only] | uninstall [--global] | scan [--staged] [files...] | ci <base>..<head> | check-agent-tokens');
    code = cmd ? 1 : 0;
  }
} catch (err) {
  // A bug in the guard must not get in the way: say so and let git or CI continue. The error text is not printed: it
  // can quote the content being checked.
  log(`push-guard: the check failed (${printable(err.code || err.name || 'error')}); not checked.`);
  if (cmd === 'ci' && process.env.GITHUB_ACTIONS) process.stdout.write('::warning title=push-guard::The check failed, nothing was checked. Is actions/checkout using fetch-depth: 0?\n');
  code = ['pre-push', 'pre-commit', 'scan', 'ci', 'check-agent-tokens'].includes(cmd) ? 0 : 1;
}
process.exit(code);
