// Run a text detector over very long input without freezing the page, and without missing values that sit on a cut.
//
// Most detectors (regex rule sets, merge passes) grow faster than the text: in the product this came from, a 1 MB CSV
// took 45 s in one piece on the page's main thread. Cutting the text into pieces fixes the time, but a value that
// straddles a cut (an email, a card number, a key) is then seen as two halves and missed. So pieces OVERLAP: any value
// shorter than the overlap is seen whole in at least one piece. Findings from all pieces are then merged: exact
// duplicates, and same-type fragments that lie inside a longer finding (the cut-off half), are dropped.
//
// Measured on the same synthetic 1 MB CSV: 44,944 ms in one piece -> 697 ms in pieces, same 53,800 findings.

export const CHUNK = 12000;
export const OVERLAP = 400;

// Last index i of ch with floor < i <= from, or -1. Only the current window is searched: text.lastIndexOf(ch, from)
// scans back to the start of the text when ch is absent, which made a long single line quadratic (10 MB: 18 s).
function lastIndexAbove(text, ch, from, floor) {
  for (let i = from; i > floor; i--) if (text[i] === ch) return i;
  return -1;
}

// Yields [offset, pieceText]. Prefers to cut at a newline, then a space, in the second half of the piece.
export function* chunks(text, size = CHUNK, overlap = OVERLAP) {
  if (overlap >= size) throw new RangeError('overlap must be smaller than size');
  if (text.length <= size) { yield [0, text]; return; }
  let start = 0;
  while (start < text.length) {
    let end = Math.min(text.length, start + size);
    if (end < text.length) {
      const floor = start + size / 2;
      const nl = lastIndexAbove(text, '\n', end, floor);
      if (nl >= 0) end = nl + 1;
      else { const sp = lastIndexAbove(text, ' ', end, floor); if (sp >= 0) end = sp + 1; }
    }
    yield [start, text.slice(start, end)];
    if (end >= text.length) return;
    start = Math.max(start + 1, end - overlap);
  }
}

// findings: [{start, end, type}] in text offsets. Keeps the longest when one of the same type lies inside another.
// Sorted by start, so only kept findings that end at or after f.start can contain f: a sliding window keeps this
// linear (the naive version was O(n^2): 55k findings took 4 s).
export function mergeFindings(findings) {
  const sorted = [...findings].sort((a, b) => a.start - b.start || (b.end - b.start) - (a.end - a.start));
  const out = [];
  let active = [];
  for (const f of sorted) {
    if (active.length > 64) active = active.filter((g) => g.end >= f.start);
    const dup = active.some((g) => g.start <= f.start && g.end >= f.end && (g.type === f.type || (g.start === f.start && g.end === f.end)));
    if (!dup) { out.push(f); active.push(f); }
  }
  return out;
}

const pause = () => new Promise((r) => setTimeout(r, 0));

// detectChunk(pieceText, offset) -> findings in PIECE offsets (sync or async). Returns findings in TEXT offsets.
// Text that fits in one chunk is detected with a single call. Between pieces the event loop gets a turn
// (yieldBetween), so a page stays responsive. Limit: anything that links values across the whole text (e.g. "this
// name was mentioned before") only works within one piece.
export async function detectInChunks(text, detectChunk, { size = CHUNK, overlap = OVERLAP, yieldBetween = true } = {}) {
  if (text.length <= size) return detectChunk(text, 0);
  const all = [];
  let first = true;
  for (const [off, piece] of chunks(text, size, overlap)) {
    if (!first && yieldBetween) await pause();
    first = false;
    for (const f of await detectChunk(piece, off)) all.push({ ...f, start: f.start + off, end: f.end + off });
  }
  return mergeFindings(all);
}
