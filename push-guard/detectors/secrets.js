// Secret detectors: API keys, passwords, JWTs, private keys, connection strings with a password.
// Vendor-prefix matching plus an entropy heuristic for unknown tokens.

import { allMatches, shannonEntropy, isNearNonSecretKeyName, finding } from './util.js';

const PASSWORD_CONTEXT_RE = /(?:password|pwd|passwd|secret)\s*[:=]\s*(\S+)/gi;

// scheme://user:pass@host[:port]/path -- credentials embedded in the URI
// itself, which is what makes this a secret rather than just an internal
// hostname (a bare hostname is not a secret).
const CREDENTIAL_CONNECTION_STRING_RE =
  /\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql|jdbc:[a-z]+):\/\/[^:\s/@]+:[^@\s/]+@[^\s'"]+/gi;

function vendorApiKeyMatches(text) {
  const out = [];
  for (const m of allMatches(/\bAKIA[0-9A-Z]{16}\b/g, text)) out.push(m);
  for (const m of allMatches(/\bAIza[0-9A-Za-z_-]{35}\b/g, text)) out.push(m);
  for (const m of allMatches(/\bsk_live_[0-9A-Za-z]{10,}\b/g, text)) out.push(m);
  for (const m of allMatches(/\bsk-(?:live|test)-[0-9A-Za-z]{4,}\b/g, text)) out.push(m);
  for (const m of allMatches(/\bsk-[0-9A-Za-z]{10,}\b/g, text)) out.push(m);
  for (const m of allMatches(/\bgh[pousr]_[0-9A-Za-z]{30,}\b/g, text)) out.push(m);
  for (const m of allMatches(/\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g, text)) out.push(m);
  return out;
}

export function detectSecrets(text) {
  const out = [];

  for (const m of vendorApiKeyMatches(text)) {
    out.push(finding('secrets', 'api_key', 'high', m.start, m.end));
  }

  for (const m of allMatches(/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g, text)) {
    out.push(finding('secrets', 'private_key', 'high', m.start, m.end));
  }

  for (const m of allMatches(CREDENTIAL_CONNECTION_STRING_RE, text)) {
    out.push(finding('secrets', 'connection_string', 'high', m.start, m.end));
  }

  // JWT: three dot-separated base64url segments, header segment must start
  // with 'eyJ' (base64 of '{"') -- tighter than a bare three-dot-segment
  // regex, which false-positives on dotted version/semver-like tokens.
  for (const m of allMatches(/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, text)) {
    out.push(finding('secrets', 'jwt', 'high', m.start, m.end));
  }

  for (const m of allMatches(PASSWORD_CONTEXT_RE, text)) {
    const valueStart = m.start + m.match.length - m.groups[1].length;
    out.push(finding('secrets', 'password', 'medium', valueStart, m.end));
  }

  // Generic high-entropy token: the only detector covering unknown, non-vendor-prefixed secrets. `medium`, or `low`
  // (reported, never enforced) when it sits next to a name like hash / sha / uuid / commit.
  for (const m of allMatches(/\b[A-Za-z0-9+/_-]{24,64}\b/g, text)) {
    const alreadyCovered = out.some((f) => f.start <= m.start && f.end >= m.end);
    if (alreadyCovered) continue;
    if (shannonEntropy(m.match) < 4.0) continue;
    const confidence = isNearNonSecretKeyName(text, m.start, m.end) ? 'low' : 'medium';
    out.push(finding('secrets', 'api_key', confidence, m.start, m.end));
  }

  return out;
}
