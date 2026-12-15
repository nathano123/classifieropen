// The Claude Code hook (UserPromptSubmit, PreToolUse and PostToolUse). It looks at what is about to be used, or at what
// a tool returned, and shows one line to the person. It never decides anything: no permission decision, never exit
// code 2, nothing added to the agent's context, and any error of its own exits 0.
//
// PostToolUse runs after the tool result has already reached the agent: it reports, it cannot prevent anything.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { countByCategory, plural } from '../push-guard/categories.js';
import { scanText, fileNameItem } from './presence.js';

const MAX_INPUT = 20 * 1024 * 1024;

// Every string in a tool call: values, field names and numbers, however deeply nested.
function strings(value) {
  const out = [];
  const stack = [value];
  while (stack.length) {
    const v = stack.pop();
    if (typeof v === 'string') out.push(v);
    else if (typeof v === 'number') out.push(String(v));
    else if (Array.isArray(v)) for (const x of v) stack.push(x);
    else if (v && typeof v === 'object') for (const [k, x] of Object.entries(v)) { out.push(k); stack.push(x); }
  }
  return out;
}

// Dedupe state between PreToolUse and PostToolUse of one call: tool_use_id -> the categories already reported for its
// input. Categories only, never a value. Kept small (the newest MAX_STATE calls), private to the user (0600), and any
// failure to read or write it is ignored: without it, a result may repeat a category the input already showed.
const MAX_STATE = 200;
const stateFile = () => path.join(process.env.REDOUBT_HOOK_STATE_DIR || os.tmpdir(), `redoubt-hook-${typeof process.getuid === 'function' ? process.getuid() : 'u'}.json`);
function loadState() {
  try { const s = JSON.parse(fs.readFileSync(stateFile(), 'utf8')); return s && typeof s === 'object' && !Array.isArray(s) ? s : {}; } catch { return {}; }
}
function saveState(state) {
  try {
    const keys = Object.keys(state);
    for (const k of keys.slice(0, Math.max(0, keys.length - MAX_STATE))) delete state[k];
    const file = stateFile();
    const tmp = `${file}.${process.pid}`;
    fs.writeFileSync(tmp, JSON.stringify(state), { mode: 0o600 });
    fs.renameSync(tmp, file);
  } catch { /* fail open */ }
}
const callKey = (event) => (typeof event?.tool_use_id === 'string' && event.tool_use_id ? `${event.session_id || ''}:${event.tool_use_id}`.slice(0, 200) : null);
const CATEGORY_NAMES = /^[A-Za-z ]{1,40}$/;

// What a tool returned: every string in the result that is not also in the input (Write and Edit echo their input).
function resultItems(event) {
  const echoed = new Set(strings(event.tool_input));
  const items = [];
  for (const text of strings(event.tool_response)) {
    if (echoed.has(text)) continue;
    for (const item of scanText(text, '', { honorAllowMarker: false })) items.push(item);
  }
  return items;
}

// -> the line to show, or null when there is nothing to say.
export function messageFor(event) {
  if (event?.hook_event_name === 'PostToolUse') {
    const key = callKey(event);
    const state = key ? loadState() : null;
    const before = new Set(state && Array.isArray(state[key]) ? state[key] : []);
    if (state && key in state) { delete state[key]; saveState(state); }
    const items = resultItems(event);
    const categories = Object.keys(countByCategory(items));
    if (!items.length || categories.every((c) => before.has(c))) return null;
    const tool = typeof event.tool_name === 'string' && /^[\w.-]{1,60}$/.test(event.tool_name) ? event.tool_name : 'tool';
    return `Redoubt: ${plural(items.length, 'sensitive item')} in what ${tool} returned (${categories.join(', ')}). The agent has already received it; nothing was stopped.`;
  }
  const prompt = event?.hook_event_name === 'UserPromptSubmit';
  const input = prompt ? event.prompt : event?.tool_input;
  const target = !prompt && input && typeof input === 'object' ? input.file_path || input.notebook_path || input.path : null;
  const file = typeof target === 'string' ? target : '';
  const items = [];
  // The agent writes tool input, so a "push-guard:allow" marker in it is not honoured here.
  for (const text of strings(input)) for (const item of scanText(text, file, { honorAllowMarker: false })) items.push(item);
  const named = file && fileNameItem(file);
  if (named) items.push(named);
  if (!prompt && items.length) {
    const key = callKey(event);
    if (key) {
      const state = loadState();
      state[key] = Object.keys(countByCategory(items)).filter((c) => CATEGORY_NAMES.test(c));
      saveState(state);
    }
  }
  if (!items.length) return null;
  return `Redoubt: ${plural(items.length, 'sensitive item')} in this ${prompt ? 'prompt' : 'call'} (${Object.keys(countByCategory(items)).join(', ')})`;
}

const say = (message) => process.stdout.write(JSON.stringify({ systemMessage: message }) + '\n');

export function cmdHook() {
  const notChecked = () => { say('Redoubt: this one could not be checked. It was not stopped.'); };
  return new Promise((resolve) => {
    const parts = [];
    let size = 0;
    process.stdin.on('data', (d) => { size += d.length; if (size <= MAX_INPUT) parts.push(d); });
    process.stdin.on('error', () => { notChecked(); resolve(0); });
    process.stdin.on('end', () => {
      try {
        if (size > MAX_INPUT) notChecked();
        else {
          const message = messageFor(JSON.parse(Buffer.concat(parts).toString('utf8')));
          if (message) say(message);
        }
      } catch { notChecked(); } // the error text is not shown: it can quote the input
      resolve(0);
    });
  });
}
