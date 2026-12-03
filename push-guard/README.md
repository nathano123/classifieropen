# push-guard

Shows when API keys, passwords or secret files are about to leave a developer's machine, and records when an AI coding
agent was the one committing. It only reports: it never stops a commit, a push or a CI run. Blocking is part of the full
Redoubt product. Runs locally; no code is sent anywhere. Node 18+, no dependencies.

```
$ git push
push-guard: 1 sensitive item (API key 1) in the 2 commits you're pushing to origin
  src/config.js:12  API key  x1  (commit 4f2a9c1)
Reported only, nothing was stopped. False alarm? Add "push-guard:allow" on that line or list the path in .pushguardignore.
```

## Three layers

| Layer | When | What it looks at | On a finding |
|---|---|---|---|
| `pre-commit` hook | `git commit` | what is staged | reports category, count, file:line |
| `pre-push` hook | `git push` (GitHub, GitLab, any remote) | every commit being pushed, incl. keys added then deleted | reports category, count, file:line, commit |
| GitHub Action | pull request / push to main | every commit in the PR | warning annotations and a run summary; the run passes |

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

## What it reports

Categories: API key, Private key, Access token, Connection string, Password, Webhook URL, Possible secret (a
random-looking string), Sensitive file (`.env*` but not `.env.example`, `*.pem`, `*.key`, `id_rsa`,
`credentials.json`, `terraform.tfstate` and similar).

Output is the category, a count and the location. Never the value, not even masked. Documented example values
(`AKIA...EXAMPLE`, `changeme`, `${VAR}`) are ignored. This is a secret scanner: personal data is out of scope here
(`redoubt-cli scan` also reports email addresses).

## False alarms

- `push-guard:allow` in a comment on that line (`gitleaks:allow` and `pragma: allowlist secret` also work).
- `.pushguardignore` at the repo root: one glob per line, e.g. `test/fixtures/`.
- `PUSH_GUARD=off git push` skips the check for one command.
- If the check itself crashes, it says so and git continues.
- A `.pushguardignore` rule that skips every file (`*`, `**`, `/` ...) is not applied, and a change to `.pushguardignore`
  in what you commit or push is always shown.

## When an AI coding agent commits or pushes

The guard recognises coding agents (Claude Code, Codex, Gemini CLI, Copilot, Cursor, Amp and others) from the variables
they set in the shells they start (`agent.js`; `AI_AGENT` or `PUSH_GUARD_AGENT=1` for others). It is a hint, not proof.
The agent is noted in the activity log. A line marked `push-guard:allow` that hides a secret while an agent is running
is still counted and reported, because an agent can add the marker itself.

## Activity log

Each run with findings goes to `~/.push-guard/logs/push-guard.jsonl`: time, commit or push, the repo's folder name,
counts per category and the detected agent. Never a value or a file path. Owner-only file and folder, 1 MiB then one
older file kept. It lives in your home folder, so no repo can turn it off; `PUSH_GUARD_LOG=off` does.

## Claude Code's token file

```bash
node push-guard/cli.js check-agent-tokens
```

Claude Code can keep sign-in and MCP OAuth tokens in `~/.claude/.credentials.json` as plain text. The command reports
how many tokens the file holds and where it is, never a value. `.credentials.json` and `.claude.json` are also reported
when they are committed.

## Scan without committing

```bash
node push-guard/cli.js scan            # all tracked files
node push-guard/cli.js scan --staged   # what's staged
```

## Try it

`sh push-guard/playground/make-playground.sh` makes a throwaway practice repo with fake keys; follow
`playground/TRY_IT.md`.

## Development

`node --test push-guard/test/*.test.js` (real commits and pushes to throwaway repos, the CI annotations, the install
copy, the agent notes and the activity log).
