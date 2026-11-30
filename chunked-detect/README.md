# chunked-detect

Run any text detector over very large input (a pasted 1 MB CSV, a 10 MB log) without freezing the page, and without
missing values that sit exactly on a cut.

```js
import { detectInChunks } from './chunks.mjs';
const findings = await detectInChunks(text, (piece, offset) => myDetector(piece)); // [{start, end, type}]
```

- Text up to 12,000 characters is detected in one call, exactly as before.
- Longer text is cut into 12,000-character pieces (at a newline or space when possible) that **overlap by 400**, so
  every value shorter than the overlap is seen whole in at least one piece.
- Findings are shifted back to text offsets and merged: duplicates from the overlaps, and same-type fragments inside a
  longer finding (the cut-off half of a value), are dropped. The merge is linear (sliding window).
- Between pieces the event loop gets a turn (`yieldBetween`, default on), so a browser page stays responsive.

Measured in the product this came from, on the same synthetic 1 MB CSV: **44,944 ms -> 697 ms**, same 53,800
findings; 10 MB went from over 60 s to 5.2 s. Values planted right on piece edges: 9/9 found with the overlap, 0/9
without it.

Limit: anything that links values across the whole text (for example "this name was mentioned earlier") only works
within one piece.

Tests: `node --test chunked-detect/test/` (includes a test that fails when the overlap is removed).
