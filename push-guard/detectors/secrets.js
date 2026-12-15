// Secret detectors: API keys, passwords, JWTs, private keys, connection strings with a password.
// Vendor-prefix matching plus an entropy heuristic for unknown tokens.

import { allMatches, shannonEntropy, isNearNonSecretKeyName, finding } from './util.js';

const PASSWORD_CONTEXT_RE = /(?:password|pwd|passwd|secret)\s*[:=]\s*(\S+)/gi;

// scheme://user:pass@host[:port]/path -- credentials embedded in the URI
// itself, which is what makes this a secret rather than just an internal
// hostname (a bare hostname is not a secret).
// scheme://user:password@host. The user may be empty (redis://:password@host, password-only auth). Web and FTP URLs
// carry credentials the same way (https://deploy:password@registry.internal/).
const CREDENTIAL_CONNECTION_STRING_RE =
  /\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql|jdbc:[a-z]+|https?|ftps?):\/\/[^:\s/@]*:([^@\s/]+)@[^\s'"]+/gi;
// A documented placeholder in the password part is not a credential: https://user:password@host, :<pass>@, :${PW}@.
const PLACEHOLDER_URL_PASSWORD = /^(?:pass(?:word)?|passwd|pwd|secret|token|changeme|x+|\*+|\.+|<[^>]*>|\$\{?[^}]*\}?|\{\{.*\}\}|%[^%]*%)$/i;

// Real bare sk- keys mix digits and letters; a letters-only one is still a key when it is long and random-cased
// (about half upper case), unlike a CamelCase class name (sk-ProductCardTitleLarge).
// In CamelCase, almost every lower-case run is the tail of a word (2+ letters); in a random string about half are a
// single letter. About 3 to 6% of letters-only random keys read as CamelCase and are missed.
function looksCamelCase(body, upper) {
  const runs = body.match(/[a-z]+/g) || [];
  if (runs.length < 3) return false;
  const single = runs.filter((r) => r.length === 1).length / runs.length;
  return single < 0.2 || (upper < 0.32 && single < 0.45);
}
function bareSkKey(body) {
  if (/\d/.test(body)) return /[A-Za-z].*[A-Za-z]/.test(body);
  const upper = (body.match(/[A-Z]/g) || []).length / body.length;
  return body.length >= 32 && upper >= 0.25 && upper <= 0.75 && !looksCamelCase(body, upper);
}

function vendorApiKeyMatches(text) {
  const out = [];
  for (const m of allMatches(/\bAKIA[0-9A-Z]{16}\b/g, text)) out.push(m);
  // Not \b at the end: a key may end in '-' or '_', where \b would need a word character next.
  for (const m of allMatches(/\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])/g, text)) out.push(m);
  for (const m of allMatches(/\bsk_live_[0-9A-Za-z]{10,}\b/g, text)) out.push(m);
  for (const m of allMatches(/\bsk-(?:live|test)-[0-9A-Za-z]{4,}\b/g, text)) out.push(m);
  // Bare sk- keys (old OpenAI: 48 random characters; DeepSeek and others: 32 hex) are long and mix digits with letters.
  // A CSS class or slug (sk-buttonprimary) is neither.
  for (const m of allMatches(/\bsk-[0-9A-Za-z]{20,}\b/g, text)) if (bareSkKey(m.match.slice(3))) out.push(m);
  for (const m of allMatches(/\bgh[pousr]_[0-9A-Za-z]{30,}\b/g, text)) out.push(m);
  for (const m of allMatches(/\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g, text)) out.push(m);
  return out.filter((m) => !isPlaceholderKey(m.match));
}

// Documentation placeholders are not keys: "ghp_" + one repeated character, "xoxb-your-bot-token-here", a body of
// x / * / dots, or one ending in EXAMPLE (AWS's documented sample key).
const PLACEHOLDER_PREFIX = /^(?:AKIA|AIza|sk_live_|sk-(?:live|test)-|sk-|gh[pousr]_|xox[baprs]-)/;
export function isPlaceholderBody(body) {
  return /EXAMPLE$/.test(body) || /^(.)\1+$/.test(body) || /^[xX*.\-_<>]+$/.test(body) ||
    /(?:^|[-_])(?:your|example|placeholder|here|token|redacted|dummy)(?:[-_]|$)/i.test(body);
}
export function isPlaceholderKey(key) {
  return isPlaceholderBody(key.replace(PLACEHOLDER_PREFIX, ''));
}

// `only` lets a caller that has already checked for each group's necessary substring skip the
// groups that cannot match (see couldMatch in ../scan.js). Omitted means run everything.
export function detectSecrets(text, only = null) {
  const run = (group) => !only || only[group];
  const out = [];

  if (run('vendor')) for (const m of vendorApiKeyMatches(text)) {
    out.push(finding('secrets', 'api_key', 'high', m.start, m.end));
  }

  if (run('privateKey')) for (const m of allMatches(/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g, text)) {
    out.push(finding('secrets', 'private_key', 'high', m.start, m.end));
  }

  if (run('connection')) for (const m of allMatches(CREDENTIAL_CONNECTION_STRING_RE, text)) {
    if (PLACEHOLDER_URL_PASSWORD.test(m.groups[1])) continue;
    // Web and FTP documentation writes https://a:b@host; a database password of 1-3 characters is still reported.
    if (/^(?:https?|ftps?):/i.test(m.match) && m.groups[1].length < 4) continue;
    out.push(finding('secrets', 'connection_string', 'high', m.start, m.end));
  }

  // JWT: three dot-separated base64url segments, header segment must start
  // with 'eyJ' (base64 of '{"') -- tighter than a bare three-dot-segment
  // regex, which false-positives on dotted version/semver-like tokens.
  if (run('jwt')) for (const m of allMatches(/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, text)) {
    out.push(finding('secrets', 'jwt', 'high', m.start, m.end));
  }

  if (run('pwContext')) for (const m of allMatches(PASSWORD_CONTEXT_RE, text)) {
    const valueStart = m.start + m.match.length - m.groups[1].length;
    out.push(finding('secrets', 'password', 'medium', valueStart, m.end));
  }

  // Generic high-entropy token: the only detector covering unknown, non-vendor-prefixed secrets. `medium`, or `low`
  // (reported, never enforced) when it sits next to a name like hash / sha / uuid / commit.
  if (run('entropy')) for (const m of allMatches(/\b[A-Za-z0-9+/_-]{24,64}\b/g, text)) {
    const alreadyCovered = out.some((f) => f.start <= m.start && f.end >= m.end);
    if (alreadyCovered) continue;
    if (shannonEntropy(m.match) < 4.0) continue;
    const confidence = isNearNonSecretKeyName(text, m.start, m.end) ? 'low' : 'medium';
    out.push(finding('secrets', 'api_key', confidence, m.start, m.end));
  }

  return out;
}
