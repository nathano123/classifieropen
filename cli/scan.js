// `redoubt-cli scan`: presence scan of files, folders or stdin. Reports only.

import fs from 'node:fs';
import path from 'node:path';
import { parseIgnore, catchAllIgnoreRules } from '../push-guard/scan.js';
import { formatRow, groupItems, plural, printable, summaryText } from '../push-guard/categories.js';
import { scanText, fileNameItem } from './presence.js';

export const MAX_BYTES = 20 * 1024 * 1024;
const MAX_ROWS = 1000;
const SKIP_DIRS = new Set(['.git', 'node_modules']);

function projectRoot(from) {
  for (let dir = from; ; dir = path.dirname(dir)) {
    if (fs.existsSync(path.join(dir, '.git'))) return dir;
    if (path.dirname(dir) === dir) return from;
  }
}

export function loadIgnore(root, warn) {
  let content;
  try { content = fs.readFileSync(path.join(root, '.pushguardignore'), 'utf8'); } catch { return []; }
  if (catchAllIgnoreRules(content).length) warn('Redoubt: a .pushguardignore rule that would skip every file was not applied.');
  return parseIgnore(content);
}

const posix = (p) => p.split(path.sep).join('/');

// Yields every regular file under the given path. Symbolic links inside a folder are not followed.
function* walk(target, skipped) {
  let st;
  try { st = fs.statSync(target); } catch { skipped.unreadable.push(target); return; }
  if (st.isFile()) { yield [target, st.size]; return; }
  if (!st.isDirectory()) return;
  const stack = [target];
  while (stack.length) {
    const dir = stack.pop();
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { skipped.unreadable.push(dir); continue; }
    entries.sort((a, b) => (a.name < b.name ? 1 : -1));
    for (const e of entries) {
      const full = path.join(dir, e.name);
      if (e.isDirectory()) { if (!SKIP_DIRS.has(e.name)) stack.push(full); } else if (e.isFile()) {
        try { yield [full, fs.statSync(full).size]; } catch { skipped.unreadable.push(full); }
      }
    }
  }
}

export function scanPaths(paths, { cwd = process.cwd(), warn = () => {} } = {}) {
  const root = projectRoot(cwd);
  const rules = loadIgnore(root, warn);
  const items = [];
  const skipped = { ignored: 0, binary: 0, large: 0, unreadable: [], missing: [] };
  const seen = new Set();
  let files = 0;
  for (const p of paths) {
    const target = path.resolve(cwd, p);
    if (!fs.existsSync(target)) { skipped.missing.push(p); continue; }
    for (const [full, size] of walk(target, skipped)) {
      if (seen.has(full)) continue;
      seen.add(full);
      const fromRoot = posix(path.relative(root, full));
      if (rules.some((re) => re.test(fromRoot))) { skipped.ignored++; continue; }
      const relative = path.relative(cwd, full);
      const shown = posix(relative.startsWith('..') ? full : relative || path.basename(full)); // outside here: say where
      const named = fileNameItem(posix(full));
      if (named) items.push({ ...named, file: shown });
      if (size > MAX_BYTES) { skipped.large++; continue; }
      let buf;
      try { buf = fs.readFileSync(full); } catch { skipped.unreadable.push(full); continue; }
      if (buf.subarray(0, 8000).includes(0)) { skipped.binary++; continue; }
      files++;
      for (const item of scanText(buf.toString('utf8'), shown)) items.push(item);
    }
  }
  return { items, files, skipped };
}

export function render({ items, files, skipped }) {
  const out = [];
  if (items.length) {
    out.push(`Redoubt: ${plural(items.length, 'sensitive item')} (${summaryText(items)})`);
    const rows = groupItems(items);
    for (const row of rows.slice(0, MAX_ROWS)) out.push(formatRow(row));
    if (rows.length > MAX_ROWS) out.push(`  ... and ${rows.length - MAX_ROWS} more locations. Scan a narrower path to list them.`);
    out.push('Reported only: Redoubt Open does not block or redact.');
  } else {
    out.push(`Redoubt: no sensitive items found by the rules${files === null ? '' : ` in ${plural(files, 'file')}`}.`);
  }
  if (skipped) {
    const parts = [
      skipped.ignored && `${skipped.ignored} on the ignore list`,
      skipped.binary && `${skipped.binary} binary`,
      skipped.large && `${skipped.large} over 20 MB`,
      skipped.unreadable.length && `${skipped.unreadable.length} unreadable`,
    ].filter(Boolean);
    if (parts.length) out.push(`Not scanned: ${parts.join(', ')}.`);
    for (const p of skipped.missing) out.push(`Not found: ${printable(p)}`);
  }
  return out.join('\n') + '\n';
}

function readStdin() {
  return new Promise((resolve, reject) => {
    const parts = [];
    let size = 0;
    process.stdin.on('data', (d) => { if (size < MAX_BYTES) parts.push(d); size += d.length; });
    process.stdin.on('end', () => resolve({ text: Buffer.concat(parts).subarray(0, MAX_BYTES).toString('utf8'), cut: size > MAX_BYTES }));
    process.stdin.on('error', reject);
  });
}

// Exit code 0 whatever is found. 2 only when a named path does not exist (a typing mistake), and never with
// --never-fail (used by the pre-commit hook).
export async function cmdScan(args) {
  const neverFail = args.includes('--never-fail');
  let paths = args.filter((a) => a !== '--never-fail' && a !== '--');
  if (!paths.length) paths = process.stdin.isTTY ? ['.'] : ['-'];
  if (paths.length === 1 && paths[0] === '-') {
    const { text, cut } = await readStdin();
    process.stdout.write(render({ items: scanText(text), files: null }));
    if (cut) process.stdout.write('Only the first 20 MB of the input were scanned.\n');
    return 0;
  }
  const result = scanPaths(paths, { warn: (m) => process.stderr.write(m + '\n') });
  process.stdout.write(render(result));
  return result.skipped.missing.length && !neverFail ? 2 : 0;
}
