---
name: redoubt-scan
description: Check a repository, folder, file, staged diff or commit range for secrets (API keys, tokens, private keys, passwords, connection strings with a password, webhook URLs) and email addresses before they are committed, pushed, pasted or shared. Use when the user asks whether code or a diff is safe to share or push, asks to scan for secrets or leaked keys, or before you commit, push or open a pull request on their behalf. Runs locally; reports the category, count and location, never the value.
argument-hint: "[path...]"
allowed-tools: Bash(node "${CLAUDE_PLUGIN_ROOT}/cli/bin.js" scan *)
---

# Redoubt Open: scan for secrets before they leave

Redoubt Open finds **secrets and email addresses only**: API keys and tokens, private keys, connection strings with a
password, hardcoded passwords, webhook URLs, random-looking strings and files that usually hold secrets (`.env`, key
files). It does **not** look for names, phone numbers, card numbers, bank accounts, national IDs or health data, so a
clean result says nothing about those. It runs on this machine, with no network, and never prints a value.

The scanner ships with this plugin. Run it with Node 18 or later:

```bash
node "${CLAUDE_PLUGIN_ROOT}/cli/bin.js" scan <path...>
```

Outside the plugin (the skill copied on its own), use `npx redoubt-cli` in place of the `node .../cli/bin.js` part.

## What to scan

| The user wants to know about | Command |
|---|---|
| The whole project | `node "${CLAUDE_PLUGIN_ROOT}/cli/bin.js" scan .` |
| Some files or folders | `node "${CLAUDE_PLUGIN_ROOT}/cli/bin.js" scan src config/app.yml` |
| What is staged for the next commit | `git diff --cached \| node "${CLAUDE_PLUGIN_ROOT}/cli/bin.js" scan -` |
| Unpushed commits | `node "${CLAUDE_PLUGIN_ROOT}/cli/bin.js" ci origin/main..HEAD` |
| Text they are about to paste somewhere | pipe it to `node "${CLAUDE_PLUGIN_ROOT}/cli/bin.js" scan -` |

`scan -` on a diff also scans removed lines and context. When only new lines matter, prefer the commit-range form.

## Reading the result

The first line is the summary: `Redoubt: no sensitive items found by the rules in N files.` or
`Redoubt: 2 sensitive items (API key 1, Password 1)`, then one line per finding with location, category and count, for
example `config/settings.py:12  API key  x1`. It reports only, so the exit code is 0 either way; read the summary line.
A non-zero exit code (2 for a path that does not exist) means the command failed: say so, and don't call the folder
clean. Also check the file count: `in 0 files` means nothing was scanned.

When something is found:

1. Tell the user the file, line and category. **Never** open the file and quote the value back, not even masked:
   the point is that the value does not travel further.
2. Suggest the usual fix: move the value to an environment variable or a secret manager, add the file to
   `.gitignore`, and if it was already committed or pushed, **rotate the key**. Removing it from the code does not take
   it out of the git history.
3. If the user says a finding is a test value, they can put `push-guard:allow` on that line. Don't add the marker
   yourself to make a finding go away.

When nothing is found, say that the rules found no secrets or email addresses. Don't call the code "safe": the rules
do not cover every format, and personal data other than email is out of scope.

## Limits worth telling the user

- It reports and never blocks. The hook that comes with this plugin prints one line when a prompt, a tool call or a
  tool result holds a secret, and lets it through. The tool-result line comes after the agent has received the
  result: it cannot undo that.
- Values hidden with zero-width or full-width characters, or split across lines, can be missed.
- UTF-16 files are skipped as binary.
