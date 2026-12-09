// The Claude Code hook (PreToolUse and UserPromptSubmit). It looks at what is about to be used and shows one line to
// the person. It never decides anything: no permission decision, never exit code 2, and any error of its own exits 0.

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

// -> the line to show, or null when there is nothing to say.
export function messageFor(event) {
  const prompt = event?.hook_event_name === 'UserPromptSubmit';
  const input = prompt ? event.prompt : event?.tool_input;
  const target = !prompt && input && typeof input === 'object' ? input.file_path || input.notebook_path || input.path : null;
  const file = typeof target === 'string' ? target : '';
  const items = [];
  // The agent writes tool input, so a "push-guard:allow" marker in it is not honoured here.
  for (const text of strings(input)) for (const item of scanText(text, file, { honorAllowMarker: false })) items.push(item);
  const named = file && fileNameItem(file);
  if (named) items.push(named);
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
