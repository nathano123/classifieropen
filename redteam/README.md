# redteam: attack any text detector

Scripts for red-teaming a PII / secret detector or redactor, built while hardening a browser data-leak guard. They
work on any detector through a three-line adapter, and use only synthetic values generated at run time.

| Script | What it attacks | Output |
|---|---|---|
| `evasion.mjs` | 13 value types x 19 disguises (zero-width, homoglyphs, full-width, Arabic-Indic digits, spacing, base64, hex, URL-encoding, reversal ...) + 8 containers (code block, table, HTML, JSON, CSV, URL query, prompt-injection text, 20k padding) | leak matrix per type, plus property checks: finding text never survives redaction, no partial overlaps, offsets in range |
| `redos.mjs` | Every regex the detector **actually runs**: `RegExp.prototype.exec` is recorded while it scans a corpus, then each regex is pumped with pathological input in its own worker with a time cap | HANG / SUPERLINEAR / SLOW per regex; exit 1 on a hang |
| `stress-size.mjs` | 6 input kinds at 100 KB -> 1 MB -> 10 MB, whole vs chunked (`../chunked-detect`), wall-clock and heap caps | time, findings, heap per size; stops growing a kind at its first failure |
| `labelled.mjs` | Hand-labelled real-shaped snippets (code, config, logs, chat) for this package: positives that must be found, negatives that must stay silent | found / false-alarm counts, misses and alarms by label |
| `bench.mjs` | Seeded synthetic corpus: format coverage and false alarms for this package | per-format and per-look-alike tables |
| `canaries.mjs` | (library) seeded, valid-format fake values: Luhn-valid cards, mod-97 IBANs, SSN-shaped numbers, Israeli IDs with check digit, vendor-shaped keys | oracle + realistic sentences without marker words, so a detector can't cheat |

## Adapter

```js
// my-adapter.mjs
export const name = 'my detector';
export async function detect(text) { return [{ start, end, type }]; }
export function redact(text, findings) { return safeText; }   // optional: default replaces with [TYPE]
```

```bash
node redteam/evasion.mjs --adapter my-adapter.mjs --n 3 --out evasion.json
node redteam/redos.mjs   --adapter my-adapter.mjs --cap-ms 8000
node redteam/stress-size.mjs --adapter my-adapter.mjs --sizes 100000,1000000
```

Three adapters are included:

- `adapters/sample-regex.mjs`: a deliberately naive regex baseline, the default target. It loses to most disguises,
  and `redos.mjs` finds a real hang in its email regex and a superlinear password lookbehind: a quick demo of what the
  tools catch.
- `adapters/push-guard-secrets.mjs`: push-guard's own secret detector. CI runs `redos.mjs` against it (13 regexes,
  0 hangs).
- `adapters/redoubt-presence.mjs`: the `redoubt-cli` presence scan, for `redos.mjs` only.

## Safety

Everything runs locally, nothing touches the network, and every value is generated from a fixed seed (no key-shaped
literal is committed). Worker heap caps and time caps keep a bad regex from taking the machine down.
