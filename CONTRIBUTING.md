# Contributing

Redoubt Open reports what sensitive data is about to leave a machine: category, count, location.
It never shows a value, never blocks, never changes anything, and never touches the network.

## The rules that do not bend

1. Report only. Nothing is blocked, redacted, rotated, or rewritten.
2. Never print, log, or store a detected value.
3. Local only. No network calls, no telemetry, no accounts.
4. Zero dependencies.
5. Fail open. A bug in Redoubt must never break a commit, push, prompt, or build.
6. Add nothing to an agent's context beyond the report itself.
7. Honest docs. If a number is in the README, a command in this repo reproduces it.
8. Synthetic data only. Never put a real key, password, or personal data in code, tests, issues, or PRs.
   Build key-shaped test values at run time from joined parts, the way the existing tests do.
9. Every fix has a test that fails without it.
10. Knowing an agent is committing may only show more, never hide anything.

A good contribution helps the person see more clearly without changing what happens to the data.
Features that act on data (blocking, validation against a provider, history rewriting) or detect
data beyond secrets and email addresses are out of scope here; open an issue first if unsure.

## Working on it

```sh
npm test                 # the suite
node redteam/bench.mjs   # accuracy on the seeded synthetic corpus
node cli/bin.js scan .   # self-scan; this repo must stay clean
```

- Detection changes need bench numbers before and after, and a look-alike test for every new rule:
  what false alarm does it risk, and what proves it does not fire?
- Performance is a correctness issue: the agent hook has a 10 second timeout, and slow input is an
  evasion. Stress-test pathological input (many tiny lines, one huge line, token-dense text).
- Report a missed secret or a false alarm with the dedicated issue template, synthetic example only.
- Security problems go through private vulnerability reporting (see `.github/SECURITY.md`), not issues.

By contributing you agree your work is licensed under the MIT licence in `LICENSE` and that you will
follow the code of conduct in `CODE_OF_CONDUCT.md`.
