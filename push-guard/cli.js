#!/usr/bin/env node
// push-guard: stops API keys, passwords and secret files from leaving
// the developer's machine. Three layers, same detection rules:
//   pre-commit  - checks what is being committed (before it is in history)
//   pre-push    - checks every commit about to be pushed (GitHub, GitLab, any remote)
//   ci          - checks a pull request's commits in CI (GitHub Action), for people without the hooks
//
//   push-guard install [--global] [--push-only]
//   push-guard uninstall [--global]
//   push-guard scan [--staged] [files...]
//   push-guard ci <base>..<head>
//   push-guard check-agent-tokens     (is Claude Code's token file on this machine readable by others?)
//
// Skipping: `push-guard:allow` on the line, globs in .pushguardignore, answer "y",
// or PUSH_GUARD=allow (ask nothing) / off (no scan). When an AI coding agent is pushing (agent.js), skipping
// also needs PUSH_GUARD_ALLOW_REASON="...". Decisions (never values) go to ~/.push-guard/logs/push-guard.jsonl.

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { scanLine, addedLinesFromPatch, checkFileName, parseIgnore, catchAllIgnoreRules, ALLOW_MARKER } from './scan.js';
import { detectAgent } from './agent.js';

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
const mode = () => (process.env.PUSH_GUARD || '').toLowerCase();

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

function scanCommits(commits, rules, opts = {}) {
  const seen = new Set();
  const findings = [];
  for (const sha of commits.slice(0, MAX_COMMITS)) {
    const patch = git(['show', '--format=', '--unified=0', '--no-color', '--no-ext-diff', '--no-renames', '--diff-filter=AM', sha]);
    scanAdded(addedLinesFromPatch(patch), rules, sha.slice(0, 7), seen, findings, opts);
    const names = git(['show', '--format=', '--name-only', '--no-renames', '--diff-filter=AM', sha]).split('\n');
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
function report(findings, context) {
  const blocks = findings.filter((f) => f.severity === 'block');
  const warns = findings.filter((f) => f.severity === 'warn');
  if (!findings.length) return { blocks, warns };
  log();
  log(c('1', `push-guard: ${blocks.length ? c('31', `${blocks.length} likely secret${blocks.length > 1 ? 's' : ''}`) : 'no secrets'}` +
    `${warns.length ? `, ${c('33', `${warns.length} warning${warns.length > 1 ? 's' : ''}`)}` : ''} ${context}`));
  log();
  for (const f of [...blocks, ...warns]) {
    const icon = f.severity === 'block' ? c('31', '  ✖') : c('33', '  ⚠');
    const where = f.line ? `${f.file}:${f.line}` : f.file;
    const extra = [f.value && c('2', f.value), f.commit && c('2', `(commit ${f.commit})`)].filter(Boolean).join('  ');
    log(`${icon} ${where}  ${f.kind}${extra ? '  ' + extra : ''}`);
  }
  log();
  return { blocks, warns };
}

function askTty(question) {
  if (process.env.PUSH_GUARD_NO_TTY) return null; // tests / CI
  let fd;
  try { fd = fs.openSync('/dev/tty', 'r+'); } catch { return null; }
  try {
    fs.writeSync(fd, question);
    const buf = Buffer.alloc(256);
    let answer = '';
    for (;;) {
      const n = fs.readSync(fd, buf, 0, buf.length, null);
      if (n <= 0) break;
      answer += buf.toString('utf8', 0, n);
      if (answer.includes('\n') || answer.includes('\r')) break;
    }
    return answer.replace(/[\x00-\x1f\x7f]/g, '').trim().toLowerCase();
  } catch { return null; } finally { fs.closeSync(fd); }
}

// Shared decision for the local hooks: secrets -> ask; warnings only -> report and continue.
// ---------- activity log ----------
// What the guard decided, never what it found: kinds and counts, the repo's folder name, who acted (person or the
// detected agent) and the reason given. Owner-only file in an owner-only folder under ~/.push-guard (set by the user, not
// by a repo: a cloned repo cannot turn it off), capped at 1 MiB with one older file kept. PUSH_GUARD_LOG=off
// turns it off. A log that cannot be written never blocks work.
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
    try { fs.fchmodSync(fd, 0o600); fs.writeSync(fd, JSON.stringify({ v: 1, ts: new Date().toISOString(), ...entry }) + '\n'); } finally { fs.closeSync(fd); }
  } catch {}
}
const countKinds = (list) => list.reduce((m, f) => ({ ...m, [f.kind]: (m[f.kind] || 0) + 1 }), {});
const MIN_REASON = 10;

function decide(findings, { context, action, history, agent = null, root = null }) {
  const { blocks, warns } = report(findings, context);
  const reason = (process.env.PUSH_GUARD_ALLOW_REASON || '').replace(/[\x00-\x1f\x7f]/g, ' ').trim().slice(0, 300) || null;
  const note = (outcome) => record({ action, repo: root ? path.basename(root) : null, outcome, agent, reason,
    blocks: countKinds(blocks), warnings: countKinds(warns), allowMarkedByAgent: warns.filter((f) => f.marker).length });
  if (!blocks.length) { if (warns.length) note('warned'); return 0; }
  if (agent) log(c('33', `This ${action} is being made by an AI coding agent (${agent}).`));
  if (history) log('Once pushed, a secret stays in the history even if a later commit deletes it, so the key would need rotating.');
  log(c('2', 'Not a secret? Add "push-guard:allow" on that line or list the path in .pushguardignore.'));
  log(c('2', history
    ? 'Real secret? Remove it, rewrite the commit (git commit --amend / git rebase -i), move it to an env var.'
    : 'Real secret? Remove it from the file (use an env var or secret manager) and stage again.'));
  log();
  const needReason = agent && (!reason || reason.length < MIN_REASON);
  const how = `PUSH_GUARD=allow PUSH_GUARD_ALLOW_REASON="why this is safe to ${action}" git ${action}`;
  if (mode() === 'allow' || mode() === 'yes') {
    // An agent may go ahead, but only with a reason a person can read later in the activity log.
    if (needReason) {
      log(c('31', `Stopped: an agent is skipping this check without a reason. To ${action} anyway, say why: ${how}`));
      note('stopped:agent-without-reason');
      return 1;
    }
    log(`PUSH_GUARD=allow set: ${action} anyway.${reason ? ` Reason recorded: ${reason}` : ''}`);
    note('allowed:env');
    return 0;
  }
  const answer = askTty(c('1', `${action[0].toUpperCase()}${action.slice(1)} anyway? [y/N] `));
  if (answer === null) {
    log(c('31', `Stopped (no terminal to ask). To ${action} anyway: ${agent ? how : `PUSH_GUARD=allow git ${action}`}`));
    note('stopped:no-terminal');
    return 1;
  }
  if (answer === 'y' || answer === 'yes') { log(`OK, going ahead with the ${action}.`); note('allowed:person-answered'); return 0; }
  log(c('31', `Cancelled. Nothing was ${action === 'push' ? 'sent' : 'committed'}.`));
  note('cancelled');
  return 1;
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
  return decide(findings, {
    context: `in the ${list.length} commit${list.length > 1 ? 's' : ''} you're pushing to ${remote || 'the remote'}`,
    action: 'push',
    history: true,
    agent,
    root,
  });
}

function cmdPreCommit() {
  if (mode() === 'off' || mode() === '0') return 0;
  const root = repoRoot();
  if (!root) return 0;
  const agent = detectAgent();
  return decide(scanStaged(loadIgnore(root), { agent }), { context: 'in what you are committing', action: 'commit', history: false, agent, root });
}

// CI: scan the commits of a range, no prompt, GitHub annotations, exit 1 on secrets.
function cmdCi(range) {
  const root = repoRoot();
  if (!root || !range) { log('Usage: push-guard ci <base>..<head>'); return 2; }
  const commits = git(['rev-list', '--no-merges', range]).split('\n').filter(Boolean);
  const findings = scanCommits(commits, loadIgnore(root));
  const { blocks, warns } = report(findings, `in ${commits.length} commit${commits.length === 1 ? '' : 's'} (${range})`);
  if (process.env.GITHUB_ACTIONS) {
    const esc = (s) => s.replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
    for (const f of [...blocks, ...warns]) {
      const level = f.severity === 'block' ? 'error' : 'warning';
      const loc = `file=${f.file}${f.line ? `,line=${f.line}` : ''}`;
      process.stdout.write(`::${level} ${loc},title=push-guard: ${esc(f.kind)}::${esc(`${f.kind}${f.value ? ` (${f.value})` : ''}${f.commit ? ` in commit ${f.commit}` : ''}. If it is real, rotate it: it is in the branch history.`)}\n`);
    }
  }
  if (!findings.length) log(`push-guard: no secrets in ${commits.length} commit${commits.length === 1 ? '' : 's'}.`);
  return blocks.length ? 1 : 0;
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
  const { blocks } = report(findings, 'found');
  if (!findings.length) log('push-guard: no secrets found.');
  return blocks.length ? 1 : 0;
}

// ---------- agent token files on this machine ----------
// Claude Code stores its sign-in and MCP OAuth tokens in .credentials.json in plain text on Linux and Windows (on macOS
// in the Keychain, falling back to the file). Reports whether the file exists, who can read it and how many tokens it
// holds, never a value. Exit 1 when the file is readable by others; 0 otherwise (a 0600 file is what Claude Code
// intends, but it is still plain text: say so).
function cmdCheckAgentTokens() {
  const dir = process.env.CLAUDE_CONFIG_DIR || path.join(os.homedir(), '.claude');
  const file = path.join(dir, '.credentials.json');
  let st;
  try { st = fs.statSync(file); } catch {
    log(`push-guard: no ${file}.${process.platform === 'darwin' ? ' On macOS Claude Code keeps its tokens in the Keychain.' : ''}`);
    return 0;
  }
  let mcp = 0, account = false, parsed = true;
  try {
    const j = JSON.parse(fs.readFileSync(file, 'utf8'));
    mcp = j && typeof j.mcpOAuth === 'object' && j.mcpOAuth ? Object.keys(j.mcpOAuth).length : 0;
    account = !!(j && (j.claudeAiOauth || j.oauthAccount));
  } catch { parsed = false; }
  const mode = st.mode & 0o777;
  const open = (mode & 0o077) !== 0;
  log(`push-guard: ${file} (permissions ${mode.toString(8).padStart(3, '0')})`);
  if (!parsed) log('  Not readable as JSON; contents not checked.');
  else log(`  Holds ${account ? 'a Claude sign-in token and ' : ''}${mcp} MCP server token${mcp === 1 ? '' : 's'}, stored as plain text.`);
  if (open) {
    log(c('31', `  Other users on this machine can read it. Fix: chmod 600 "${file}"`));
    return 1;
  }
  log('  Only you can read it, but any program running as you (including agents and their tools) can. Never commit or sync this file; sign out of MCP servers you no longer use.');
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
  for (const name of ['cli.js', 'scan.js', 'agent.js', 'package.json', 'README.md', 'action.yml', 'detectors']) {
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
  const run = readsStdin ? `printf '%s\\n' "$input" | "$NODE" "${cli}" ${sub} "$@" || exit 1` : `"$NODE" "${cli}" ${sub} "$@" || exit 1`;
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

function cmdInstall(args) {
  const global = args.includes('--global');
  const pkg = installPackageCopy();
  const hooks = guardHooks(args);
  if (global) {
    const dir = globalHooksDir();
    let current = '';
    try { current = git(['config', '--global', 'core.hooksPath']).trim(); } catch {}
    if (current && path.resolve(current.replace(/^~/, os.homedir())) !== dir && !args.includes('--force')) {
      log(`core.hooksPath is already set globally to ${current}. Re-run with --force to replace it.`);
      return 1;
    }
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
  const root = repoRoot();
  if (!root) { log('Not inside a git repository. Use --global to install for every repo.'); return 1; }
  const hooksDir = path.resolve(root, git(['rev-parse', '--git-path', 'hooks'], { cwd: root }).trim());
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
  // A bug in the guard must not silently block work: say so and let git continue.
  log(`push-guard check failed (${String(err.message).split('\n')[0]}); not checked.`);
  code = ['pre-push', 'pre-commit'].includes(cmd) ? 0 : 1;
}
process.exit(code);
