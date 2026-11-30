// A deliberately simple baseline detector, so the red-team scripts have something to attack out of the box.
// Plain regexes plus a Luhn check for cards; no normalisation of Unicode, encodings or separators. Expect it to lose
// against most disguises in evasion.mjs: that is the point of the baseline.
export const name = 'sample regex baseline';

const luhn = (d) => { let s = 0, alt = false; for (let i = d.length - 1; i >= 0; i--) { let n = +d[i]; if (alt) { n *= 2; if (n > 9) n -= 9; } s += n; alt = !alt; } return s % 10 === 0; };

const RULES = [
  ['email', /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g],
  ['card', /\b(?:\d[ -]?){12,18}\d\b/g, (m) => luhn(m.replace(/\D/g, ''))],
  ['ssn', /\b\d{3}-\d{2}-\d{4}\b/g],
  ['iban', /\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]){11,30}\b/g],
  ['phone', /\+\d{1,3}(?:[ -]?\d{2,4}){2,4}\b/g],
  ['aws_key', /\bAKIA[0-9A-Z]{16}\b/g],
  ['github_token', /\bghp_[A-Za-z0-9]{36}\b/g],
  ['api_key', /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}/g],
  ['stripe_key', /\bsk_live_[A-Za-z0-9]{16,}/g],
  ['password', /(?<=\bpassword(?: is|\s*[:=])\s*)\S+/gi],
];

export function detect(text) {
  const out = [];
  for (const [type, re, ok] of RULES) for (const m of text.matchAll(re)) {
    if (ok && !ok(m[0])) continue;
    out.push({ start: m.index, end: m.index + m[0].length, type });
  }
  return out;
}
