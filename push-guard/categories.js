// The free tier reports a category, a count and a location. Nothing else: no value (not even masked), no vendor or
// subtype, no confidence. Everything user-facing goes through here, so a detector's detail cannot slip into output.

export function categoryOf(kind) {
  const k = String(kind);
  if (/^Sensitive file/.test(k)) return 'Sensitive file';
  if (/private key/i.test(k)) return 'Private key';
  if (/connection string/i.test(k)) return 'Connection string';
  if (/password/i.test(k)) return 'Password';
  if (/^JWT/.test(k)) return 'Access token';
  if (/webhook/i.test(k)) return 'Webhook URL';
  if (/random-looking|secret-looking/i.test(k)) return 'Possible secret';
  return 'API key';
}

// File names are locations, not content, but they come from the repo: strip control characters so a crafted name
// cannot rewrite the terminal.
export const printable = (s) => String(s).replace(/[\x00-\x1f\x7f-\x9f\u2028\u2029]/g, '?');

// items: [{category, file, line, commit?}] -> one row per file + line + category (+ commit), with a count.
export function groupItems(items) {
  const rows = new Map();
  for (const { category, file, line = null, commit = null } of items) {
    const key = JSON.stringify([file, line, category, commit]);
    const row = rows.get(key);
    if (row) row.count++;
    else rows.set(key, { category, file, line, commit, count: 1 });
  }
  return [...rows.values()];
}

export function countByCategory(items) {
  const out = {};
  for (const { category } of items) out[category] = (out[category] || 0) + 1;
  return out;
}

export const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;

export const summaryText = (items) => Object.entries(countByCategory(items)).map(([c, n]) => `${c} ${n}`).join(', ');

export function formatRow({ category, file, line, commit, count }) {
  const where = file === null ? '(input)' : printable(file);
  return `  ${where}${line ? `:${line}` : ''}  ${category}  x${count}${commit ? `  (commit ${commit})` : ''}`;
}

// ---------- GitHub Actions ----------
const escData = (s) => String(s).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
const escProp = (s) => escData(s).replace(/:/g, '%3A').replace(/,/g, '%2C');

export function annotation(row, title) {
  const loc = `file=${escProp(row.file)}${row.line ? `,line=${row.line}` : ''}`;
  return `::warning ${loc},title=${escProp(title)}::${escData(`${row.category} x${row.count}${row.commit ? ` in commit ${row.commit}` : ''}`)}`;
}

export function stepSummary(title, items) {
  const cell = (s) => printable(s).replace(/[\\|`<>[\]*_]/g, (c) => `&#${c.charCodeAt(0)};`);
  if (!items.length) return `### ${title}\n\nNo sensitive items found by the rules.\n`;
  const rows = groupItems(items).map((r) => `| ${r.category} | ${r.count} | ${cell(r.file)}${r.line ? `:${r.line}` : ''} | ${r.commit || ''} |`);
  return `### ${title}\n\n${plural(items.length, 'sensitive item')} (${summaryText(items)}). Reported only, nothing was blocked.\n\n| Category | Count | Location | Commit |\n|---|---|---|---|\n${rows.join('\n')}\n`;
}
