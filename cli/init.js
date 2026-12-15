// `redoubt-cli init [--remove]`: adds the observational hook to this project's .claude/settings.json.
//
// The program is copied into .claude/redoubt/, so the hook runs without npx and without the network. Existing settings
// are merged, never replaced, and the original file is kept as settings.json.redoubt-backup. --remove puts that
// original back byte for byte; if the settings were edited after init, only Redoubt's entries are taken out instead,
// so the edits are not lost.

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { printable } from '../push-guard/categories.js';

const PACKAGE = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const OURS = '.claude/redoubt/cli/bin.js';
const COMMAND = `node "$CLAUDE_PROJECT_DIR/${OURS}" hook`;
const EVENTS = { PreToolUse: { matcher: '*' }, PostToolUse: { matcher: '*' }, UserPromptSubmit: {} };
const PROGRAM = ['cli', 'push-guard/scan.js', 'push-guard/categories.js', 'push-guard/detectors', 'chunked-detect/chunks.mjs'];

const sha = (buf) => crypto.createHash('sha256').update(buf).digest('hex');
const read = (file) => { try { return fs.readFileSync(file); } catch (e) { if (e.code === 'ENOENT') return null; throw e; } };
const isOurs = (hook) => typeof hook?.command === 'string' && hook.command.includes(OURS);
const hasOurs = (groups) => Array.isArray(groups) && groups.some((g) => Array.isArray(g?.hooks) && g.hooks.some(isOurs));
const isObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);

class Refused extends Error {}

function paths(dir) {
  const claude = path.join(dir, '.claude');
  const settings = path.join(claude, 'settings.json');
  const program = path.join(claude, 'redoubt');
  return { claude, settings, backup: `${settings}.redoubt-backup`, program, state: path.join(program, 'install.json') };
}

function parseSettings(buf, file) {
  if (buf === null) return {};
  let json;
  // The parser's message is not shown: it quotes the file, which can hold keys.
  try { json = JSON.parse(buf.toString('utf8')); } catch { throw new Refused(`${file} is not valid JSON. Nothing was changed.`); }
  const hooks = json?.hooks;
  if (!isObject(json) || (hooks !== undefined && !isObject(hooks)) || Object.keys(EVENTS).some((e) => hooks?.[e] !== undefined && !Array.isArray(hooks[e]))) {
    throw new Refused(`${file} has an unexpected shape. Nothing was changed.`);
  }
  return json;
}

function copyProgram(p) {
  fs.mkdirSync(p.program, { recursive: true });
  for (const name of PROGRAM) {
    const dest = path.join(p.program, name);
    fs.rmSync(dest, { recursive: true, force: true });
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.cpSync(path.join(PACKAGE, name), dest, { recursive: true, filter: (src) => !/[\\/]test$/.test(src) });
  }
  const { version } = JSON.parse(fs.readFileSync(path.join(PACKAGE, 'package.json'), 'utf8'));
  fs.writeFileSync(path.join(p.program, 'package.json'), JSON.stringify({ type: 'module', private: true, version }, null, 2) + '\n');
}

export function install(dir) {
  const p = paths(dir);
  const original = read(p.settings);
  const json = parseSettings(original, p.settings);
  const priorState = read(p.state);
  if (!priorState && fs.existsSync(p.program) && fs.readdirSync(p.program).length) {
    throw new Refused(`${p.program} already exists and was not made by Redoubt. Nothing was changed.`);
  }
  const missing = Object.keys(EVENTS).filter((e) => !hasOurs(json.hooks?.[e]));
  const state = priorState ? JSON.parse(priorState.toString('utf8')) : { hadSettings: original !== null, madeClaudeDir: !fs.existsSync(p.claude) };
  copyProgram(p);
  if (!missing.length) {
    fs.writeFileSync(p.state, JSON.stringify(state, null, 2) + '\n');
    return { changed: false, p };
  }
  if (!priorState && original !== null) {
    if (fs.existsSync(p.backup) && !fs.readFileSync(p.backup).equals(original)) {
      let n = 1;
      while (fs.existsSync(`${p.backup}.${n}`)) n++;
      fs.renameSync(p.backup, `${p.backup}.${n}`);
    }
    fs.writeFileSync(p.backup, original, { mode: fs.statSync(p.settings).mode & 0o777 });
  }
  json.hooks ??= {};
  for (const event of missing) (json.hooks[event] ??= []).push({ ...EVENTS[event], hooks: [{ type: 'command', command: COMMAND, timeout: 10 }] });
  const next = Buffer.from(JSON.stringify(json, null, 2) + '\n');
  // --remove may put the backup back only if nothing was edited by someone else since the original was saved.
  const saved = read(p.backup);
  const pristine = !priorState || (original !== null && saved !== null && original.equals(saved));
  // The state is written first: if writing the settings fails, --remove still knows what to undo.
  fs.writeFileSync(p.state, JSON.stringify({ ...state, written: pristine ? sha(next) : null }, null, 2) + '\n');
  fs.writeFileSync(p.settings, next);
  return { changed: true, p };
}

function withoutOurs(json) {
  for (const event of Object.keys(EVENTS)) {
    const groups = json.hooks?.[event];
    if (!hasOurs(groups)) continue;
    json.hooks[event] = groups
      .map((g) => (Array.isArray(g?.hooks) && g.hooks.some(isOurs) ? { ...g, hooks: g.hooks.filter((h) => !isOurs(h)) } : g))
      .filter((g) => !Array.isArray(g?.hooks) || g.hooks.length);
    if (!json.hooks[event].length) delete json.hooks[event];
  }
  if (json.hooks && !Object.keys(json.hooks).length) delete json.hooks;
  return json;
}

export function remove(dir) {
  const p = paths(dir);
  const current = read(p.settings);
  const stateBuf = read(p.state);
  const json = parseSettings(current, p.settings);
  const installed = Object.keys(EVENTS).some((e) => hasOurs(json.hooks?.[e]));
  if (!stateBuf && !installed) return { result: 'nothing', p };
  const state = stateBuf ? JSON.parse(stateBuf.toString('utf8')) : {};
  let result;
  const untouched = current !== null && state.written === sha(current);
  const backup = read(p.backup);
  if (untouched && state.hadSettings && backup !== null) {
    fs.writeFileSync(p.settings, backup);
    fs.rmSync(p.backup);
    result = 'restored';
  } else if (untouched && state.hadSettings === false) {
    fs.rmSync(p.settings);
    result = 'deleted';
  } else if (installed) {
    fs.writeFileSync(p.settings, JSON.stringify(withoutOurs(json), null, 2) + '\n');
    result = 'edited';
  } else {
    result = 'nothing';
  }
  if (stateBuf) fs.rmSync(p.program, { recursive: true, force: true });
  if (state.madeClaudeDir) { try { fs.rmdirSync(p.claude); } catch {} }
  return { result, p };
}

export function cmdInit(args) {
  const out = (s) => process.stdout.write(s + '\n');
  let dir = process.cwd();
  let removing = false;
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--remove') removing = true;
    else if (args[i] === '--dir' && args[i + 1]) dir = path.resolve(args[++i]);
    else { out('Usage: redoubt-cli init [--remove] [--dir <project folder>]'); return 2; }
  }
  const same = (a, b) => { try { return fs.realpathSync(a) === fs.realpathSync(b); } catch { return false; } };
  if (same(dir, os.homedir())) {
    out('Run this inside a project folder. Installing into your home folder is not supported yet.');
    return 1;
  }
  try {
    if (removing) {
      const { result, p } = remove(dir);
      if (result === 'nothing') out('Redoubt is not installed in this project. Nothing was changed.');
      else if (result === 'restored') out(`Removed. ${printable(p.settings)} is back to exactly what it was before init.`);
      else if (result === 'deleted') out('Removed. There was no settings.json before init, so there is none now.');
      else out(`Removed Redoubt's hook entries. The settings were edited after init, so your edits were kept.${fs.existsSync(p.backup) ? ` The pre-init copy is still at ${printable(p.backup)}.` : ''}`);
      return 0;
    }
    const { changed, p } = install(dir);
    out(changed ? `Installed. Claude Code hook added to ${printable(p.settings)}` : 'Already installed. Program files refreshed, settings unchanged.');
    if (changed && fs.existsSync(p.backup)) out(`Original kept at ${printable(p.backup)}`);
    out('It shows one line when a prompt, a tool call or a tool result holds sensitive data. It never blocks; the result line comes after the agent has the result.');
    out('Restart Claude Code in this project to load it. Undo: npx redoubt-cli init --remove');
    return 0;
  } catch (err) {
    out(err instanceof Refused ? printable(err.message) : `Could not finish (${printable(err.code || err.name)}). Check the permissions of the .claude folder.`);
    return 1;
  }
}
