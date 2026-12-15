// Presence scan: is there sensitive data in this text, of which category, on which line. Never returns a value.
// Secrets come from push-guard's rules; this adds email addresses and handles lines too long for push-guard.

import { scanLine, checkFileName, ALLOW_MARKER, normalizeForScan } from '../push-guard/scan.js';
import { categoryOf } from '../push-guard/categories.js';
import { chunks } from '../chunked-detect/chunks.mjs';
import { decodedFindings } from './decode.js';

const PIECE = 4000; // push-guard skips lines over 5000 characters
const OVERLAP = 400; // pieces overlap, so a value on a cut is still seen whole

// Every quantifier is bounded and a match can only start at the start of a run, so this stays linear on hostile input.
const EMAIL = /(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.){1,8}[A-Za-z]{2,24}(?![A-Za-z0-9])/g;
// Not a person: git remotes, no-reply senders, retina image names, and the domains reserved for documentation
// (example.com, example.org, example.net and the .example TLD, RFC 2606), which can never reach anyone.
const NOT_A_PERSON = /^(git|no-?reply|do-?not-?reply)@|@[^@]*\.(png|jpe?g|gif|svg|webp|css|js)$|@users\.noreply\.|@(?:[A-Za-z0-9-]+\.)*example(?:\.(?:com|org|net))?$/i;

// Anchored on "://" so it stays linear (a scheme-first pattern rescans every word of a long dotted line).
const URL_USERINFO = /:\/\/[^\s/@]{0,256}@/g;
const MARKER_ALL = new RegExp(ALLOW_MARKER.source, 'gi');

function secretFindings(line, file) {
  if (line.length <= PIECE) return scanLine(line, file).map((r) => ({ start: r.start, category: categoryOf(r.kind) }));
  const found = new Map(); // offset in the line -> category (the overlap shows some values twice)
  for (const [offset, piece] of chunks(line, PIECE, OVERLAP)) {
    for (const r of scanLine(piece, file)) if (!found.has(offset + r.start)) found.set(offset + r.start, categoryOf(r.kind));
  }
  return [...found].map(([start, category]) => ({ start, category }));
}

// Inside decoded text only ruled formats count (see decode.js).
const ruledOnly = (text) => (text.length >= 10 ? secretFindings(normalizeForScan(text), '').map((f) => f.category).filter((c) => c !== 'Possible secret') : []);

function secretCategories(line, file) {
  const direct = secretFindings(line, file);
  const decoded = decodedFindings(line, ruledOnly);
  if (!decoded.length) return direct.map((f) => f.category);
  // An encoded run that decodes to a known format is reported as that format, not also as a random-looking string.
  const inDecoded = (f) => decoded.some((d) => f.start >= d.start && f.start < d.end);
  return [...direct.filter((f) => !(f.category === 'Possible secret' && inDecoded(f))).map((f) => f.category), ...decoded.flatMap((d) => d.categories)];
}

// -> categories found on one line. honorAllowMarker=false is used by the agent hook: the agent writes that text, so it
// could add the marker itself.
export function lineCategories(line, file = '', { honorAllowMarker = true } = {}) {
  // Nothing fits in under 6 characters (the shortest possible email); no secret fits in under 10.
  if (line.length < 6) return [];
  line = normalizeForScan(line);
  if (ALLOW_MARKER.test(line)) {
    if (honorAllowMarker) return [];
    line = line.replace(MARKER_ALL, ' ');
  }
  const out = line.length >= 10 ? secretCategories(line, file) : [];
  // The user:password@ of a URL is not an email address: postgres://app:secret@db.internal is a connection string.
  if (line.includes('://')) line = line.replace(URL_USERINFO, ':// ');
  if (line.includes('@')) for (const m of line.matchAll(EMAIL)) if (!NOT_A_PERSON.test(m[0])) out.push('Email address');
  return out;
}

// -> [{category, file, line}]
export function scanText(text, file = null, options) {
  const items = [];
  const lines = text.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].endsWith('\r') ? lines[i].slice(0, -1) : lines[i];
    if (line.length < 6) continue; // no email or secret fits; see lineCategories
    for (const category of lineCategories(line, file || '', options)) items.push({ category, file, line: i + 1 });
  }
  return items;
}

// A file that should rarely be shared, whatever is in it (.env, a private key file ...).
export const fileNameItem = (file) => (checkFileName(file) ? { category: 'Sensitive file', file, line: null } : null);
