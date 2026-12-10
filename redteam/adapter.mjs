// The red-team scripts test ANY text detector through a small adapter module:
//
//   export const name = 'my detector';
//   export async function detect(text) { return [{ start, end, type }]; }   // offsets into text
//   export function redact(text, findings) { return safeText; }             // optional
//
// Without redact(), every finding is replaced by [TYPE] (overlapping findings are joined first, so no tail of a
// value survives between two findings). Pass the adapter with --adapter path/to/adapter.mjs.
import path from 'node:path';
import { pathToFileURL } from 'node:url';

export const arg = (n, d) => { const i = process.argv.indexOf(n); return i > 0 ? process.argv[i + 1] : d; };

export function defaultRedact(text, findings) {
  const spans = findings.map((f) => ({ ...f })).sort((a, b) => a.start - b.start);
  const joined = [];
  for (const f of spans) {
    const last = joined.at(-1);
    if (last && f.start < last.end) last.end = Math.max(last.end, f.end);
    else joined.push(f);
  }
  let out = '', at = 0;
  for (const f of joined) { out += text.slice(at, f.start) + `[${String(f.type).toUpperCase()}]`; at = f.end; }
  return out + text.slice(at);
}

export async function loadAdapter(p = arg('--adapter', new URL('./adapters/sample-regex.mjs', import.meta.url).pathname)) {
  const mod = await import(pathToFileURL(path.resolve(p)).href);
  if (typeof mod.detect !== 'function') throw new Error(`${p}: an adapter must export detect(text)`);
  return {
    name: mod.name || path.basename(p),
    path: path.resolve(p),
    detect: async (t) => mod.detect(t),
    redact: mod.redact || defaultRedact,
    reportsSpans: mod.reportsSpans !== false,
  };
}
