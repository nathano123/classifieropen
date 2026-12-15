# Limitations

Redoubt Open tells you about sensitive data its rules recognise. It misses things. "No sensitive items found" does
not mean there are none.

## Detection is rules only

Patterns and an entropy check. There is no AI model in this package. An AI model for the agent hook is a possible
follow-up; it is not built.

It looks for API keys and tokens, private keys, connection strings with a password, hardcoded passwords, webhook
URLs, random-looking strings, files that usually hold secrets, and email addresses.

It does **not** look for names, phone numbers, postal addresses, card numbers, bank accounts, national IDs, health or
financial details, or company-confidential text.

## Ways to get past it

Found with the red-team kit in [`redteam/`](../redteam/) against these rules (local runs, 2026-12-03 and 2026-12-13,
synthetic values, four key types). Each of these hid at least some secrets:

- combining marks (accents) added to characters, and non-Latin digits (Arabic-Indic and others)
- characters separated by spaces or dots
- encodings, partly (since 0.1.4): base64, base64url, hex and URL encoding are decoded and the text checked again,
  **at most two layers deep** (base64 of base64 is found, three layers is not), only runs of 16 to 8,192 characters
  between separators, at most 32 runs a line and 64 KB of decoded text a line. Inside decoded text only formats with a
  rule count (vendor keys, private keys, connection strings, labelled passwords), never "Possible secret". Other
  encodings (gzip, reversing, ROT13, XOR, encryption) are not decoded: they hide short keys such as AWS key ids
- writing digits as words, splitting a value over two lines

Zero-width characters, soft hyphens, direction marks, full-width forms and Cyrillic/Greek look-alike letters inside a
value are normalised before scanning, so they no longer hide a key or a password label.

Anyone, including an AI agent, who wants to get a value past the check can.

## Known gaps

- **Long lines** (over 400 characters, for example minified code or a long one-line prompt): keys with a known prefix,
  private key headers, connection strings, tokens, email addresses and named passwords are still found;
  random-looking strings ("Possible secret") are not reported on minified-looking lines.
- **Passwords** are found only next to words like `password =` or `secret:`. Two choices made against false alarms
  can miss one:
  - A value of two to six plain words that reads as a field label is skipped: it ends in "password" ("Hardcoded
    password", "Your password here") or starts with a word like "Enter", "Confirm", "Your" or "Wrong". A passphrase
    that is written like a label ("Enter the dragon") is missed.
  - A key named exactly `PWD` is the shell's working directory, not a password, and is skipped. `pwd`, `db_pwd` count.
  - A key named only `PASS` counts only in an upper-case `PASS=value` assignment at the start of a line (.env,
    shell, `export`), not in `"PASS": "…"`, which is usually a test result, nor in lower-case `pass=` or after
    another command (`env PASS=… run`). `DB_PASS`, `SMTP_PASS` and the like always count.
- **Secret-named values** (`api_key`, `access_token`, `client_secret`, `signing_key` and the like) are reported when
  the value is a literal of 8 or more characters. A value made only of words, version tags and short numbers is
  taken for a name or a message and skipped: `'access_token'`, `'x-goog-api-key'`, `"client_secret_basic"`,
  `"Your token has expired."`. A real secret written that way (a passphrase under `api_key`) is missed; under a
  password key it is still found. A letters-only value under such a name is skipped too.
- **Mailgun and WooCommerce keys** (`key-` plus 32 hex, `ck_` / `cs_` plus 40 hex) are reported only with the vendor's
  name or a key name on the same line (`MAILGUN_API_KEY=`, `consumer_secret:`), because ids use the same shapes
  (`cache-key-<md5>`). A bare one is missed.
- **Bare `sk-` keys** need 20 or more characters mixing digits and letters, or, with no digit, 32 or more characters
  of which a quarter to three quarters are upper case and which does not read as CamelCase. A letters-only key
  with almost no upper case, or one that happens to read as CamelCase (about 3 to 6% of random ones), is missed.
  A CamelCase class name made of many one-letter words can still be reported.
- **Short random strings need a name** (since 0.1.4). A random-looking string under 40 characters is reported as
  "Possible secret" only when a secret-like word stands just before it (`token`, `secret`, `api_key`, `auth`,
  `Bearer`, `credential`, `password`, `key` and similar). **A short key of an unknown format, written bare or under
  an ordinary name (`const x = "..."`, `cacheKey: "..."`), is not reported.** Keys with a known prefix are found
  whatever their length and name. The reason: on 894 MB of real code on the maintainer's machine, this removed
  about 13,400 reports, nearly all ids and hashes in lock files and bundles; in the benchmark, false alarms fell from
  5.8% to 1.9% while formats with rules stayed at 100%.
- **False alarms** (measured in [BENCHMARKS.md](BENCHMARKS.md)): a random-looking string of 40 characters or more is
  reported as "Possible secret", on purpose, so long base64 blobs are reported too (about half of 48-character base64
  blobs in the benchmark). Integrity hashes are not: a value of exactly a
  digest's length after `sha256-`, `sha384-` or `sha512-`, and HTTP public-key pins (`pin-sha256="` plus 43 characters
  and `=`). **That is also a hiding place:** a secret of an unknown
  format, written as `sha512-` plus 86 characters and `==`, is not reported. Keys with a known prefix are still
  found inside it.
- **Formats with no rule** (many vendors that gitleaks covers) are found only when they look random enough to be a
  "Possible secret".
- **Documented example values** (containing `EXAMPLE`, `changeme`, `placeholder`, `${...}` and similar) are ignored.
- **Not read:** binary files, PDFs, Office documents, images, archives, files over 20 MB. `scan` says how many files it
  did not scan.
- **Folders skipped:** `.git` and `node_modules`. Paths in `.pushguardignore` are skipped.
- **Allow markers:** a line containing `push-guard:allow`, `gitleaks:allow` or `pragma: allowlist secret` is skipped
  by `scan`, the git hooks and CI (the agent hook ignores the marker).
- **CI:** merge commits are scanned against their first parent, and a first push of the default branch is scanned
  from the empty tree, root commit included. At most 1,000 commits per run. GitHub shows only the first few
  annotations; the run summary lists all of them.

## The Claude Code hook

- It sees what is in the prompt, the tool call and the tool result (PostToolUse): the content of a file the agent
  read, a command's output, a web page it fetched.
- **The tool-result line comes too late to prevent anything.** Claude Code runs PostToolUse after the result has
  already been passed to the agent. The line tells you what the agent now holds, so you can rotate a key; it does not
  keep it from the agent or from the model.
- A result is not reported again for a category its own tool call already showed. To know that, the hook keeps a
  small file in the system temporary folder (`redoubt-hook-<uid>.json`, readable only by you) with the tool call's id
  and the categories it reported, never a value. If the file cannot be read or written, a result may repeat a
  category; nothing else changes.
- It does not see the model's replies, or files attached by other means.
- It never blocks. If it fails or takes longer than 10 seconds, the action goes ahead.
- It is only for Claude Code. Other agents are not hooked.
- Tested on macOS. Not tested on Windows.
- An agent with file access can edit or remove the hook.

## Speed

One cleanup pattern for password values slows down on very unusual input (thousands of quote or bracket characters in
a row). Lines are cut into pieces, which keeps this to milliseconds per line.
