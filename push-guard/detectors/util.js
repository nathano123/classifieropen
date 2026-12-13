// Small helpers for the secret detectors. No dependencies.

export function shannonEntropy(str) {
  const freq = {};
  for (const ch of str) freq[ch] = (freq[ch] || 0) + 1;
  let entropy = 0;
  for (const count of Object.values(freq)) {
    const p = count / str.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

export function allMatches(regex, text) {
  const out = [];
  const re = new RegExp(regex.source, regex.flags.includes('g') ? regex.flags : regex.flags + 'g');
  let m;
  while ((m = re.exec(text)) !== null) {
    out.push({ match: m[0], start: m.index, end: m.index + m[0].length, groups: m });
    if (m[0].length === 0) re.lastIndex++;
  }
  return out;
}

// A high-entropy token next to one of these names (git SHA, file hash, UUID, trace id ...) is far more likely to be
// exactly that than a secret, so it is downgraded, never dropped. Names are matched as word parts, so user_id,
// requestId and build-id all count as ids, while 'id' inside 'valid' does not. A secret-like name wins over an
// id-like one: secret_id and access_token_id are not downgraded.
const NON_SECRET_KEY_NAMES = [
  // No sha* names: exact-length SRI digests are handled in scan.js, and a padded blob after
  // "sha512-" must stay a possible secret. commit_sha and sha256_hash still match via commit/hash.
  'hash', 'digest', 'md5', 'commit',
  'checksum', 'uuid', 'guid', 'id', 'identifier', 'fingerprint', 'etag',
  'revision', 'rev', 'trace', 'request', 'session', 'build',
];
const SECRET_KEY_RE = /\b(?:secret|token|password|passwd|pwd|credential|private|auth)\b|\bapi key\b/;
const NON_SECRET_KEY_RE = new RegExp(`\\b(?:${NON_SECRET_KEY_NAMES.join('|')})\\b`);
export function isNearNonSecretKeyName(text, start, end, window = 40) {
  // Context only, never the token itself: a random value containing "...Hash..." must not downgrade itself.
  const context = text.slice(Math.max(0, start - window), start) + ' ' + text.slice(end, Math.min(text.length, end + 20));
  const split = context
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2')
    .replace(/[_-]+/g, ' ')
    .toLowerCase();
  // Keep the unsplit form too: ETag splits to "e tag", and the name is etag.
  const words = split + ' ' + context.replace(/[_-]+/g, ' ').toLowerCase();
  if (SECRET_KEY_RE.test(words)) return false;
  return NON_SECRET_KEY_RE.test(words);
}

export function finding(category, subtype, confidence, start, end) {
  return { category, subtype, confidence, start, end };
}
