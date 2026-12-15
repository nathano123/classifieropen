# Redoubt Open

**See what your coding agent is about to leak, before it leaves your machine.**

[![ci](https://github.com/nathano123/classifieropen/actions/workflows/ci.yml/badge.svg)](https://github.com/nathano123/classifieropen/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/redoubt-cli)](https://www.npmjs.com/package/redoubt-cli)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

![A staged coding agent session: the Redoubt hook reports an API key and an email address in a tool call](docs/demo.gif)

<sub>The agent session in the animation is staged. The Redoubt line is real hook output on synthetic data.</sub>

Your coding agent reads files, runs commands and sends what it finds to a model. Redoubt Open watches each prompt and
tool call on your machine and tells you, in one line, when one holds an API key, a password, a private key or an email
address. It never blocks, never changes anything and never sends anything anywhere.

## For Claude Code

Needs Node 18+. No configuration, no account, no dependencies, no network calls.

```
/plugin marketplace add nathano123/classifieropen
/plugin install redoubt@redoubt
```

Or, for one project only:

```bash
npx redoubt-cli init
```

From then on, Claude Code shows one line when a prompt or tool call holds something, and carries on:

```
Redoubt: 2 sensitive items in this call (API key, Email address)
```

It also looks at what a tool returned, such as the content of a file the agent read or a command's output:

```
Redoubt: 3 sensitive items in what Read returned (API key, Password, Email address). The agent has already received it; nothing was stopped.
```

That second line comes **after** the result has reached the agent. It tells you what the agent now has; it does not
prevent anything.

`init` copies the hook into `.claude/redoubt/`, merges it into `.claude/settings.json` and keeps your original as
`settings.json.redoubt-backup`. `npx redoubt-cli init --remove` undoes it. Use the plugin or `init`, not both: with
both, you see each line twice.

## Check a folder or a file

```
$ npx redoubt-cli scan .
Redoubt: 3 sensitive items (API key 1, Email address 2)
  config.js:2  API key  x1
  leads.csv:3  Email address  x2
Reported only: Redoubt Open does not block or redact.
```

Scan standard input with `cat file | npx redoubt-cli scan -`.

## What the plugin adds

The plugin adds the same observational hook as `init`, for every project, plus a skill Claude uses when you ask
whether code or a diff is safe to push. Nothing is copied into your project.

- **Hook** (UserPromptSubmit, PreToolUse and PostToolUse): one line when a prompt, a tool call or a tool result holds
  a secret or an email address. The tool-result line comes after the agent has received the result: it reports, it
  does not prevent. It never blocks, never adds anything to Claude's context and fails open.
- **Skill** `/redoubt:redoubt-scan [path...]`: Claude runs `scan` on the project, some files, the staged diff or the
  unpushed commits, and reports the location and category, never the value. Claude also uses it on its own before it
  commits or pushes for you.

From a shell: `claude plugin marketplace add nathano123/classifieropen && claude plugin install redoubt@redoubt`.
On Claude Code 2.1.275 or later, `/plugin install redoubt --marketplace nathano123/classifieropen` does both in one
step.

## In your team

GitHub Action, on pull requests. It annotates file and line, writes a run summary, and never fails the build:

```yaml
steps:
  - uses: actions/checkout@v4
    with: { fetch-depth: 0 }
  - uses: nathano123/classifieropen@v0.1.4
```

[pre-commit](https://pre-commit.com), reports and never stops the commit:

```yaml
repos:
  - repo: https://github.com/nathano123/classifieropen
    rev: v0.1.4
    hooks: [{ id: redoubt-scan }]
```

## Benchmarks

Measured on this package, on a synthetic corpus anyone can regenerate (`node redteam/bench.mjs --gitleaks`), with
gitleaks 8.30.1 run on the same samples for comparison. Synthetic values test whether a format is covered, not
real-world accuracy. Details and per-format tables: [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

| | redoubt-cli 0.1.4 | gitleaks 8.30.1 |
|---|---|---|
| Found: the 35 secret formats in the corpus | 100.0% | 78.2% |
| Found: email addresses | 100% | 0% (not in its scope) |
| Found: a key hidden with zero-width, Cyrillic or full-width characters | 100% | 10.3% |
| Found: a known key in base64, hex or URL encoding (two layers at most) | 100% | 64.8% |
| False alarms on 27 kinds of look-alikes (hashes, ids, placeholders, names) | 1.6% | 0.0% |
| Scan time, 1 MB / 10 MB of prose | 35 ms / 343 ms (0.1.2) | not measured |

**The trade-off is deliberate.** redoubt-cli reports a random-looking string as "Possible secret", so a key in a
format it has no rule for is still seen: bare when it is 40 characters or longer, and under 40 when a secret-like
word stands next to it (`token`, `secret`, `api_key`, `Bearer`, `password` and similar). A short bare random string is
far more often an id than a key, so it is not reported. That category causes all of its false alarms on this corpus:
without it, they drop to 0%. Most of the rest are base64 blobs of 40 characters and more, which it cannot tell apart
from an unknown key. Several of the 35 formats were added because they have hex or lower-case bodies no entropy check can
see, and gitleaks has no default rule for some of them; it covers many more vendor formats than this package and is
the better choice when a false alarm costs you a failed build. redoubt-cli only reports, so it leans the other way.

**It misses things.** Read [docs/LIMITATIONS.md](docs/LIMITATIONS.md): rules only, known ways to get past it, formats it
does not read.

## What this is, and what it is not

Redoubt Open **shows you** what sensitive data is about to move: the category, a count and the location. Nothing else.
It never prints a value, and it never blocks, redacts or changes anything.

The full Redoubt product classifies in depth, blocks and redacts.

**Full product:** ask in [GitHub Issues](https://github.com/nathano123/classifieropen/issues).

## What it looks for

API keys and tokens, private keys, connection strings with a password, hardcoded passwords, webhook URLs,
random-looking strings, files that usually hold secrets (`.env`, key files and the like) and email addresses.
Skip a false alarm with `push-guard:allow` on the line, or list paths in `.pushguardignore`.

## Contributing

- `git clone https://github.com/nathano123/classifieropen.git && cd classifieropen && npm test` (Node 18+, nothing to install)
- **Synthetic data only**, in tests, fixtures, issues and examples. Build key-shaped values at run time.
- No runtime dependencies and no network calls: a test enforces both.
- Redoubt Open is visibility only. Changes that block, redact or print more than category, count and location are out
  of scope.
- A fix comes with a test that fails without it.
- Security reports: see [SECURITY.md](.github/SECURITY.md).

## What is in this repository

| Folder | What it is |
|---|---|
| [`cli/`](cli/) | The `redoubt-cli` package: presence scan, the observational Claude Code hook, and the CI check. |
| [`push-guard/`](push-guard/) | Git `pre-commit` / `pre-push` hooks and a GitHub Action that report API keys, passwords and secret files about to be committed or pushed. **Agent-aware:** the log notes which coding agent was committing, and allow-markers added while an agent runs are still counted. Never stores values. |
| [`agent-detect/`](agent-detect/) | Which AI coding agent (21 known) is running the current process, from the environment it sets. JavaScript and Swift, both checked against one shared set of test vectors. |
| [`chunked-detect/`](chunked-detect/) | Run any detector over megabytes of text in overlapping pieces, so it doesn't freeze the page or miss values on a cut. 1 MB CSV: 45 s -> 0.7 s with the same findings. |
| [`redteam/`](redteam/) | Attack any text detector through a 3-line adapter: evasion matrix (19 disguises x 8 containers), ReDoS fuzzing of every regex it actually runs, size stress up to 10 MB, synthetic canaries with valid checksums. |
| [`docs/`](docs/red-teaming-a-browser-dlp-extension.md) | How a browser data-leak extension was red-teamed in real Chrome: methods, findings and fixes. |

```bash
node push-guard/cli.js install --global      # git hooks for every repo on this machine
node redteam/evasion.mjs                     # attack the sample detector
node redteam/redos.mjs                       # ...and find the regex that hangs it
```

## Design notes

- **Agents are a new kind of committer.** An agent can add `push-guard:allow` or an ignore rule as easily as a
  person. Agent detection is used only to *show more* (a count, a log line), never to hide anything.
- **Tests with teeth.** Each fix was tested against the old code first, and the test had to fail there.
- **Synthetic data only.** Every key-shaped or card-shaped value in the tests is generated at run time or is a
  published example value. No real secret is committed.

## License

MIT. See [LICENSE](LICENSE). `agent-detect` credits the
[detect-coding-agent](https://github.com/sunsided/detect-coding-agent) crate (MIT / Apache-2.0) for its signal list.
