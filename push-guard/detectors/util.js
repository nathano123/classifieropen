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
// exactly that than a secret, so it is downgraded, never dropped. Whole words only: 'id' must not fire inside 'valid'.
const NON_SECRET_KEY_NAMES = [
  'hash', 'digest', 'sha', 'sha1', 'sha256', 'md5', 'commit', 'commit_sha',
  'checksum', 'uuid', 'guid', 'id', '_id', 'fingerprint', 'etag',
  'revision', 'rev', 'trace_id', 'request_id', 'session_id',
];
// Compiled once: building 18 RegExps per token dominated the cost of token-dense input.
const NON_SECRET_KEY_RE = new RegExp(`\\b(?:${NON_SECRET_KEY_NAMES.join('|')})\\b`);
export function isNearNonSecretKeyName(text, start, end, window = 20) {
  const slice = text.slice(Math.max(0, start - window), Math.min(text.length, end + window)).toLowerCase();
  return NON_SECRET_KEY_RE.test(slice);
}

export function finding(category, subtype, confidence, start, end) {
  return { category, subtype, confidence, start, end };
}
