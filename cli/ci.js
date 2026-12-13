// `redoubt-cli ci <base>..<head>`: what do the commits of a pull request add? Writes warning annotations and a run
// summary in GitHub Actions. Always exits 0: a finding, or a failure of the check itself, never fails the build.

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import { addedLinesFromPatch } from '../push-guard/scan.js';
import { annotation, groupItems, plural, stepSummary } from '../push-guard/categories.js';
import { lineCategories, fileNameItem } from './presence.js';
import { loadIgnore, render } from './scan.js';

const MAX_COMMITS = 1000;
const git = (args, cwd) => execFileSync('git', ['-c', 'core.quotepath=false', ...args], { cwd, encoding: 'utf8', maxBuffer: 512 * 1024 * 1024, stdio: ['ignore', 'pipe', 'ignore'] });

let remergeDiff = true;
// One commit's diff: with --remerge-diff where git has it; without it, a merge commit shows nothing.
function showCommit(run, merge) {
  if (remergeDiff) { try { return run(['--remerge-diff']); } catch { remergeDiff = false; } }
  return merge() ? '' : run([]);
}
const isMerge = (sha, cwd) => git(['rev-list', '--parents', '-n', '1', sha, '--'], cwd).trim().split(' ').length > 2;

export function scanRange(range, cwd = process.cwd(), warn = () => {}) {
  if (!range || range.startsWith('-')) throw new Error('bad range');
  const root = git(['rev-parse', '--show-toplevel'], cwd).trim();
  const rules = loadIgnore(root, warn);
  const ignored = (file) => rules.some((re) => re.test(file));
  // Merge commits included: a secret added by the merge itself (an "evil merge", or a conflict resolution) is in no
  // branch commit. --remerge-diff shows only what the merge changed compared with git's own automatic merge, so a
  // clean merge shows nothing, and merging main into a branch does not re-report everything main changed.
  // Git older than 2.36 has no --remerge-diff: merge commits are then skipped, as before.
  // A range from the empty tree (4b825dc...) scans a first push, root commit included.
  const commits = git(['rev-list', range, '--'], root).split('\n').filter(Boolean);
  const items = [];
  const seen = new Set(); // the same added line in two commits is one item
  const show = (sha, ...extra) => showCommit((flags) => git(['show', ...flags, '--format=', '--no-color', '--no-ext-diff', '--no-textconv', '--no-renames', '--diff-filter=AM', ...extra, sha, '--'], root), () => isMerge(sha, root));
  for (const sha of commits.slice(0, MAX_COMMITS)) {
    const commit = sha.slice(0, 7);
    for (const { file, line, text } of addedLinesFromPatch(show(sha, '--unified=0'))) {
      if (ignored(file) || seen.has(`${file}\0${text}`)) continue;
      seen.add(`${file}\0${text}`);
      for (const category of lineCategories(text, file)) items.push({ category, file, line, commit });
    }
    for (const file of show(sha, '--name-only').split('\n').filter(Boolean)) {
      if (ignored(file) || seen.has(`${file}\0`)) continue;
      seen.add(`${file}\0`);
      const named = fileNameItem(file);
      if (named) items.push({ ...named, commit });
    }
  }
  return { items, commits: commits.length };
}

export function cmdCi(args) {
  const actions = !!process.env.GITHUB_ACTIONS;
  let result;
  try {
    result = scanRange(args[0], process.cwd(), (m) => process.stderr.write(m + '\n'));
  } catch {
    const why = 'Redoubt could not read this commit range, so nothing was checked. Use actions/checkout with fetch-depth: 0.';
    process.stdout.write(actions ? `::warning title=Redoubt::${why}\n` : `${why}\nUsage: redoubt-cli ci <base>..<head>\n`);
    return 0;
  }
  const { items, commits } = result;
  process.stdout.write(`Checked ${plural(Math.min(commits, MAX_COMMITS), 'commit')}${commits > MAX_COMMITS ? ` of ${commits}` : ''}.\n`);
  process.stdout.write(render({ items, files: null }));
  if (actions) {
    for (const row of groupItems(items)) process.stdout.write(annotation(row, 'Redoubt') + '\n');
    try { if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, stepSummary('Redoubt visibility scan', items)); } catch {}
  }
  return 0;
}
