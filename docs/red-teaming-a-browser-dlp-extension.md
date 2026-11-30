# Red-teaming a browser data-leak guard: methods and results

Notes from hardening Redoubt, a Chrome extension + macOS app that catches personal data and secrets before
they are sent to AI chat sites and AI agent tools. The tools in this repo came out of this work. Product internals
(detection rules, model, site integrations) are not part of this repo; this is about **how** it was tested.

## Ground rules

- Synthetic values only, generated from a seed with valid formats and checksums (`redteam/canaries.mjs`).
- All attack traffic local: real Chrome for Testing driving the unpacked extension against local mock pages of the six
  supported AI sites, behind a local TLS proxy that logged every request. DNS for every other name pointed nowhere.
- After each run, the extension's own storage and console output were searched for every planted value.
- Size tests grew 100 KB -> 1 MB -> 10 MB with time and heap caps; no zip bombs.

## What was attacked

| Target | How |
|---|---|
| The send check | 15 user actions (Enter, Ctrl+Enter, Send button, Tab+Space, edit a sent message, regenerate, upload, drag-drop, paste ...) x 6 sites = 90 cases, plus 12 hostile-page and DOM-drift variants |
| Detection and redaction | 13 value types x 19 disguises + 8 containers, 3 values each (`redteam/evasion.mjs`) |
| Regex denial of service | every regex the pipeline actually runs, recorded at runtime (`redteam/redos.mjs`) |
| Size | 6 input kinds up to 10 MB (`redteam/stress-size.mjs`) |
| Agent tool calls | values hidden in numbers, field names, split across fields, base64, the destination URL |
| The git secret guard | bypass review + end-to-end hook tests (`push-guard/test`) |

## Selected findings (all fixed)

| Found | Fix | Result |
|---|---|---|
| Editing an already-sent message and clicking its Save/Send button skipped the check on all 6 sites | hold any send-labelled control next to an editable box with text; re-click the same button after redaction | real Chrome: 6/90 -> 0/90 leaks in the normal cases |
| Send control was a `div[role=button]`, not a `<button>` | same change | fixed |
| Arabic-Indic / Persian digits and combining accents hid every value (30/39 leaked) | fold text before detection, map offsets back | back to the plain baseline |
| Overlapping findings: the tail of the second value was sent unchanged | redact the union | property check P2 = 0 |
| A name after a 50k-character token froze the page 1.8 s (quadratic regex) | linear scan | < 300 ms |
| 1 MB CSV pasted and sent: 45 s on the main thread; 10 MB never finished | `chunked-detect` (overlapping pieces, yield between) | 697 ms; 10 MB 5.2 s; same findings |
| Many findings: 1 MB ran out of memory; merges were quadratic | per-value engine runs, sliding-window merge | 10 MB / 307k findings in 2.2 s |
| Agent gateway: a card as a JSON number, a key as a field name, a key split across fields, a value in the URL reached the tool | scan numbers, keys, joined values, the URL | 7/7 now ask first |
| Git guard: a `*` line in the repo's ignore file turned it off; an agent could skip it without a trace | catch-all rules not applied; agent detection; reason required; content-free log | push-guard tests |

A few hostile-page cases (pages built to fight the extension) are still open and are not described here until fixed.

## Lessons

1. **Test the real browser, not just the function.** The worst leak (the edit button) was invisible to unit tests:
   detection was perfect, the send path just never asked.
2. **Record the regexes, don't list them.** Wrapping `RegExp.prototype.exec` during a scan found 205 regexes across
   rules, helpers and libraries, more than any hand-made list.
3. **Separate the oracle from the input.** Planted values carry ids only in the oracle; the text the detector sees
   has no "TEST" or "CANARY" words to cheat on.
4. **Give every test teeth.** Each fix's test was run against the old code first and had to fail (for chunking: with
   the overlap set to 0, all 9 edge values are lost).
5. **Agents change the threat model of developer tools.** An agent can add an allow-marker or an ignore rule as easily
   as a person, so the guard now records who acted and asks agents for a reason.
