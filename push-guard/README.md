# push-guard

Stops API keys, passwords and secret files from leaving a developer's machine, and knows when an AI coding agent is
the one committing. Runs locally; no code is sent anywhere. Node 18+, no dependencies.

```
$ git push
push-guard: 1 likely secret in the 2 commits you're pushing to origin

  ✖ src/config.js:12  Anthropic API key  sk-ant************Ue  (commit 4f2a9c1)

Once pushed, a secret stays in the history even if a later commit deletes it, so the key would need rotating.
Push anyway? [y/N]
```

## Three layers

| Layer | When | What it checks | On a secret |
|---|---|---|---|
| `pre-commit` hook | `git commit` | what is staged | asks "Commit anyway? [y/N]" |
| `pre-push` hook | `git push` (GitHub, GitLab, any remote) | every commit being pushed, incl. keys added then deleted | asks "Push anyway? [y/N]" |
| GitHub Action | pull request / push to main | every commit in the PR | fails the check, annotates file:line |

The hooks catch it on the developer's machine; the Action catches people who never installed the hooks or used
`--no-verify`.

## Install (developer machine)

Needs Node 18+.

```bash
node push-guard/cli.js install --global      # from a clone of this repo
```

- Copies the program to `~/.push-guard/push-guard`, so switching branches or deleting this repo never turns it off.
- Sets `git config --global core.hooksPath ~/.push-guard/hooks`. Each repo's own hooks in `.git/hooks` keep running.
- `--push-only` skips the commit check. `install` without `--global` sets up only the current repo.
- Repos that set their own `core.hooksPath` (e.g. husky) override it; add
  `node ~/.push-guard/push-guard/cli.js pre-push "$@"` to their pre-push hook.
- Remove: `node ~/.push-guard/push-guard/cli.js uninstall --global`.

## Install (GitHub Action)

```yaml
# .github/workflows/secrets.yml
on: [pull_request]
jobs:
  secrets:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with: { fetch-depth: 0 }   # full history: every commit is checked
      - uses: actions/setup-node@v4
        with: { node-version: 20 }
      - uses: nathano123/classifieropen/push-guard@main
```

This repo runs it on itself (`.github/workflows/ci.yml`). Locally: `node push-guard/cli.js ci <base>..<head>`.

## What it checks

| Stops (asks first / fails CI) | Only warns |
|---|---|
| Vendor keys: AWS, Anthropic, OpenAI, GitHub, GitLab, Stripe, Slack, Google, npm, Hugging Face, SendGrid | Random-looking strings not named like a secret |
| Private keys, JWTs, DB connection strings with a password | |
| Hardcoded passwords (string literals, `.env`/yaml values; not `os.environ[...]`) | |
| Random strings assigned to `secret`/`token`/`api_key`-named variables | |
| Files: `.env*` (not `.env.example`), `*.pem`, `*.key`, `id_rsa`, `credentials.json`, `terraform.tfstate` ... | |

Detection = `detectors/secrets.js` (vendor prefixes, private keys, JWTs, connection strings, an entropy check for
unknown tokens) plus code-specific patterns in `scan.js`. Documented example values (`AKIA...EXAMPLE`, `changeme`,
`${VAR}`) are ignored. Personal data (names, emails, cards) is out of scope: this is a secret scanner. Values are always masked; the full secret is never printed.

## False alarms

- `push-guard:allow` in a comment on that line (`gitleaks:allow` and `pragma: allowlist secret` also work).
- `.pushguardignore` at the repo root: one glob per line, e.g. `test/fixtures/`.
- Answer `y`, or `PUSH_GUARD=allow git push`. `PUSH_GUARD=off` skips the scan.
- With no terminal to ask (GUI git clients, scripts), a secret stops the commit/push; use the variable above.
- If the guard itself crashes, it says so and lets git continue (never silently blocks work).
- A `.pushguardignore` rule that skips every file (`*`, `**`, `/` ...) is not applied, and a change to `.pushguardignore`
  in what you commit or push is always shown: the file comes with the repo, so a cloned repo cannot quietly turn the
  guard off.

## When an AI coding agent commits or pushes

The guard recognises coding agents (Claude Code, Codex, Gemini CLI, Copilot, Cursor, Amp and others) from the
variables they set in the shells they start (`agent.js`; `AI_AGENT` or `PUSH_GUARD_AGENT=1` for others). It is a hint, not
proof, and is only used to ask for more, never to allow anything. When an agent is acting:

- Skipping the check needs a reason a person can read later:
  `PUSH_GUARD=allow PUSH_GUARD_ALLOW_REASON="synthetic key for the tests" git push`. Without one it stops.
- A line marked `push-guard:allow` that hides a secret is listed as a warning instead of silently skipped (an agent can
  add the marker itself). It does not stop the push.
- A change to `.pushguardignore` stops, like a secret, until a reason is given.

## Activity log

Each decision with findings goes to `~/.push-guard/logs/push-guard.jsonl`: time, commit or push, the repo's folder name,
the outcome (`cancelled`, `allowed:env`, `stopped:agent-without-reason` ...), counts per kind of finding, the detected
agent and the reason given. Never a value or a file path. Owner-only file and folder, 1 MiB then one older file kept.
It lives in your home folder, so no repo can turn it off; `PUSH_GUARD_LOG=off` does.

## Claude Code's token file

```bash
node push-guard/cli.js check-agent-tokens
```

Claude Code keeps its sign-in and MCP OAuth tokens in `~/.claude/.credentials.json` as plain text on Linux and Windows
(on macOS in the Keychain, with this file as a fallback). The command says whether the file exists, who can read it and
how many tokens it holds, never a value, and exits 1 when other users can read it. The guard also blocks committing
`.credentials.json` and `.claude.json` (user settings that often hold MCP server keys).

## Scan without committing

```bash
node push-guard/cli.js scan            # all tracked files
node push-guard/cli.js scan --staged   # what's staged
```

## Try it

`sh push-guard/playground/make-playground.sh` makes a throwaway practice repo with fake keys; follow
`playground/TRY_IT.md`.

## Development

`node --test push-guard/test/*.test.js` (16 tests, incl. real commits and pushes to throwaway repos, the CI
annotations, the install copy, the agent rules and the activity log). Not published to npm.
