// Decode and rescan: a value written in base64, hex or URL encoding is decoded and the result is checked again, so
// `echo <base64 of a key>` or a Kubernetes Secret's data field is seen. At most two layers (base64 of base64), with
// size caps, and inside decoded text only ruled formats count (vendor keys, private keys, connection strings, labelled
// passwords): never "Possible secret", because decoded bytes of anything look random. Linear: the line is split on
// separator characters, and every candidate and every decoded text has a size cap.

const SEPARATORS = /[\s"'`,;:()<>[\]{}=|\\]+/;
const MIN = 16; // shorter encodings hold no key worth a rule
const MAX_TOKEN = 8192; // longer runs are skipped, not cut: a cut changes what base64 decodes to
const MAX_TOKENS_PER_TEXT = 32;
const MAX_DECODED_PER_LINE = 64 * 1024;
export const MAX_LAYERS = 2;

const BASE64 = /^[A-Za-z0-9+/_-]+$/;
const HEX = /^(?:[0-9a-f]{2})+$|^(?:[0-9A-F]{2})+$/;
const PERCENT = /%[0-9A-Fa-f]{2}/;

// Decoded text is used only when it reads as text: a hash or random bytes decode to binary and are dropped here.
function readsAsText(s) {
  if (s.length < 10) return false;
  let ok = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if ((c >= 0x20 && c < 0x7f) || c === 0x09 || c === 0x0a || c === 0x0d) ok++;
  }
  return ok / s.length >= 0.95;
}

function decodeOne(token) {
  const out = [];
  if (PERCENT.test(token)) {
    try { const d = decodeURIComponent(token); if (d !== token) out.push(d); } catch { /* not valid percent-encoding */ }
  }
  if (token.length >= 32 && HEX.test(token)) out.push(Buffer.from(token, 'hex').toString('latin1'));
  else if (BASE64.test(token)) {
    const body = token.replace(/=+$/, '');
    if (body.length % 4 !== 1) out.push(Buffer.from(body, /[-_]/.test(body) ? 'base64url' : 'base64').toString('latin1'));
  }
  return out.filter(readsAsText);
}

// -> [{start, end, text}] for the encoded runs of one text, decoded once. start/end are offsets in that text.
function decodeLayer(text, budget) {
  const found = [];
  let pos = 0;
  let tried = 0;
  for (const part of text.split(SEPARATORS)) {
    const start = text.indexOf(part, pos);
    pos = start + part.length;
    // Trailing '=' is padding, which the split removed.
    if (part.length < MIN || part.length > MAX_TOKEN) continue;
    if (++tried > MAX_TOKENS_PER_TEXT) break;
    for (const d of decodeOne(part)) {
      if (budget.left < d.length) return found;
      budget.left -= d.length;
      found.push({ start, end: start + part.length, text: d });
    }
  }
  return found;
}

// rescan(text) -> categories of the ruled findings in one decoded text (its caller filters out "Possible secret").
// -> [{start, end, categories}] for encoded runs of `line` whose decoded content (up to MAX_LAYERS deep) holds a ruled
// finding. start/end are offsets in `line`.
export function decodedFindings(line, rescan) {
  const budget = { left: MAX_DECODED_PER_LINE };
  const out = [];
  for (const outer of decodeLayer(line, budget)) {
    const categories = [];
    for (const l of outer.text.split('\n')) categories.push(...rescan(l));
    // Second layer: encoded runs inside what the first decoded to.
    for (const inner of decodeLayer(outer.text, budget)) for (const l of inner.text.split('\n')) categories.push(...rescan(l));
    if (categories.length) out.push({ start: outer.start, end: outer.end, categories });
  }
  return out;
}
