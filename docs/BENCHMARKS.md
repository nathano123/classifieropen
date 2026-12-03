# Benchmarks

Read this first: **none of these numbers measures the `redoubt-cli scan` command.** The detection numbers were
measured on the rules engine of the full Redoubt product, which is not part of this repository. This package uses a
smaller set of rules (secrets and email addresses) whose accuracy has **not been measured**. The raw data and
evaluation code for these runs are not in this repository, so you cannot reproduce them from here.

| Result | What was measured | Dataset | Date | Method |
|---|---|---|---|---|
| 89.1% recall, 0.4% false-alarm rate | Full product, rules only (no AI model) | Golden set v1, **development tier**: 962 values that must be caught and 523 negative controls, synthetic, English, German and Hebrew | 2026-12-02 | Share of must-catch values fully covered; share of negative controls flagged. **The rules were tuned on this tier**, so it is not a holdout. Compare the next row. |
| 79.7% recall, 7.6% false-alarm rate | Full product, rules only (no AI model) | Golden set v1, **holdout tier**: 666 values that must be caught and 367 negative controls, synthetic, English, German and Hebrew | 2026-12-02 | Same measures. One run after tuning; no fix was chosen by looking at this tier. 95% interval: recall 76.5 to 82.6%, false alarms 5.3 to 10.8% (28 of 367). |
| 0 of 770 clean items flagged | Full product, rules only | seed-v1: 2,100 **generated (synthetic)** work items, 770 of them clean | 2026-12-01 | Count of clean items with at least one finding. **The rules were tuned on this set**: it is a regression baseline, not real-world accuracy. |
| 1 MB CSV scan: 45 s to 0.7 s | The chunking method in [`chunked-detect/`](../chunked-detect/), measured inside the full product's browser extension | One synthetic 1 MB CSV, same machine | 2026-11-29 | Wall-clock on the page's main thread, whole text against overlapping pieces: 44,944 ms to 697 ms, 53,800 findings both ways. |

## What we do not claim

- No accuracy figure for real, hand-labelled data.
- No accuracy figure for this package.
- No comparison with other tools.
