# classifieropen

Open-source tools from building **Redoubt**, a local guard that stops personal data and secrets from reaching AI chat
sites and AI coding agents. This repo has the parts that are useful on their own: a git secret guard that knows
when an AI agent is the one pushing, coding-agent detection, a way to run detectors over huge input, and a red-team
kit for testing any PII or secret detector.

Plain Node 18+ and Swift, no dependencies, nothing leaves your machine.

| Folder | What it is |
|---|---|
| [`push-guard/`](push-guard/) | Git `pre-commit` / `pre-push` hooks and a GitHub Action that stop API keys, passwords and secret files from being committed or pushed. **Agent-aware:** when Claude Code, Codex, Cursor and others commit, skipping the check needs a written reason, allow-markers an agent adds are shown, and every decision goes to a log that never stores values. |
| [`agent-detect/`](agent-detect/) | Which AI coding agent (21 known) is running the current process, from the environment it sets. JavaScript and Swift, both checked against one shared set of test vectors. |
| [`chunked-detect/`](chunked-detect/) | Run any detector over megabytes of text in overlapping pieces, so it doesn't freeze the page or miss values on a cut. 1 MB CSV: 45 s -> 0.7 s with the same findings. |
| [`redteam/`](redteam/) | Attack any text detector through a 3-line adapter: evasion matrix (19 disguises x 8 containers), ReDoS fuzzing of every regex it actually runs, size stress up to 10 MB, synthetic canaries with valid checksums. |
| [`docs/`](docs/red-teaming-a-browser-dlp-extension.md) | How a browser data-leak extension was red-teamed in real Chrome: methods, findings and fixes. |

## Quick start

```bash
git clone https://github.com/nathano123/classifieropen.git && cd classifieropen
npm test                                     # push-guard, agent-detect, chunked-detect (23 tests)
node push-guard/cli.js install --global      # guard every repo on this machine
node redteam/evasion.mjs                     # attack the sample detector
node redteam/redos.mjs                       # ...and find the regex that hangs it
```

### push-guard in action

```
$ git push
push-guard: 1 likely secret in the 2 commits you're pushing to origin

  ✖ src/config.js:12  Anthropic API key  sk-ant************Ue  (commit 4f2a9c1)

Once pushed, a secret stays in the history even if a later commit deletes it, so the key would need rotating.
Push anyway? [y/N]
```

When an agent tries to skip the check:

```
$ PUSH_GUARD=allow git commit -m "add config"      # run by Claude Code
push-guard: 1 likely secret in what you are committing

  ✖ a.js:1  Anthropic API key  sk-ant************Ue

This commit is being made by an AI coding agent (claude-code).
...
Stopped: an agent is skipping this check without a reason. To commit anyway, say why:
PUSH_GUARD=allow PUSH_GUARD_ALLOW_REASON="why this is safe to commit" git commit
```

### Use push-guard in GitHub Actions

```yaml
on: [pull_request]
jobs:
  secrets:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with: { fetch-depth: 0 }
      - uses: actions/setup-node@v4
        with: { node-version: 20 }
      - uses: nathano123/classifieropen/push-guard@main
```

## Design notes

- **Agents are a new kind of committer.** An agent can add `push-guard:allow` or an ignore rule as easily as a
  person. Agent detection is used only to *ask for more* (a reason, a log line), never to allow anything.
- **Tests with teeth.** Each fix was tested against the old code first, and the test had to fail there.
- **Synthetic data only.** Every key-shaped or card-shaped value in the tests is generated at run time or is a
  published example value. No real secret is committed.

## License

MIT. See [LICENSE](LICENSE). `agent-detect` credits the
[detect-coding-agent](https://github.com/sunsided/detect-coding-agent) crate (MIT / Apache-2.0) for its signal list.
