# Changelog

## 0.1.4 (2026-12-15)

### Added
- The Claude Code hook also looks at tool results (PostToolUse): the content of a file the agent read, a command's
  output. It reports after the result has already reached the agent, so it tells you what the agent now holds; it
  does not prevent anything. Categories and counts only. A category the tool call itself already showed is not
  repeated, using a small state file that holds tool-call ids and categories, never values. Added to the plugin and
  to `init` (run `npx redoubt-cli init` again in a project that already has the hook to add it there; `--remove`
  takes it out).
- Discord bot tokens have a rule (they were found only as "Possible secret" before, which the change above would
  have dropped).
- **Decode and rescan.** A value written in base64, base64url, hex or URL encoding is decoded and checked again, at
  most two layers deep, with size caps (16 to 8,192 characters a run, 32 runs and 64 KB of decoded text a line).
  Inside decoded text only formats with a rule count, never "Possible secret". An encoded run that decodes to a known
  format is reported as that format instead of as a random-looking string. Covers `echo <base64> | base64 -d`,
  Kubernetes Secret data fields and percent-encoded connection strings. Added to the ReDoS and size-stress suites.

### Changed
- **Policy: "Possible secret" under 40 characters needs context.** A bare random-looking string shorter than 40
  characters is no longer reported; it is when a secret-like word (`token`, `secret`, `api_key`, `auth`, `Bearer`,
  `credential`, `password`, `key`) stands just before it. 40 characters and over, and every format with a rule, are
  unchanged. Benchmark false alarms 5.8% -> 1.9%, formats with rules still 100%. A short key of an unknown format
  written bare is now missed: see LIMITATIONS.

### Fixed
- Credentials in URLs are reported as a connection string for web and FTP URLs too (`https://user:…@host`,
  `ftp://`, `ftps://`), and with an empty user (`redis://:…@host`, password-only auth). Placeholders in the password
  part (`:password@`, `:<password>@`, `:${TOKEN}@`, `:changeme@`) are not.
- The `user:password@` part of a URL is no longer also counted as an email address.
- A Google API key ending in `-` or `_` was missed when nothing else on the line looked random.

## 0.1.3 (2026-12-14)

### Fixed
- A prompt padded with megabytes of tiny lines no longer runs the hook into its 10 s
  timeout, which used to let a key after the padding go unreported. A keyword/prefix
  prefilter skips lines that cannot match; benchmark output is unchanged.
- "Possible secret" context suppression now reads name word-parts across snake, camel
  and kebab case: `user_id`, `requestId` and `build_id` silence it the way `id=` and
  `hash=` already did. Secret-like names still report: `secret_id` and
  `access_token_id` are not silenced.
- Named passwords and Basic-auth credentials are found on long lines. The minified-line
  heuristic no longer suppresses them on long prose or long JSON; "Possible secret"
  stays suppressed on minified-looking lines.
- CI and push-guard scan merge commits (diffed against their first parent) and a
  repository's first push (scanned from the empty tree, root commit included). Before,
  a secret added by a merge itself, or present in the first push of `main`, was in no
  scanned commit.
- Invisible and look-alike characters no longer hide a secret: zero-width, bidi and
  soft-hyphen characters are stripped, full-width characters folded, and Cyrillic/Greek
  homoglyphs mapped to the Latin letter they imitate before scanning. Ordinary Russian
  and Hebrew prose stays clean.
- A secret-named key with a plain literal value is reported: `api_key`, `token`,
  `access_token`, `secret_key`, `private_key` and `encryption_key` were missed when the
  value did not look random. Display labels, code expressions, and names about a secret
  (`api_key_id`, `token_url`, `secret_name`, `private_key_path`, `cache_key`) stay silent.
- Merge commits no longer re-report changes already on `main` (`--remerge-diff`).
- Mailgun and WooCommerce hex ids without vendor context, translated diagnostic
  messages under secret-named keys, and HTTP public-key pins are no longer false alarms.

### Added
- Rules for fourteen more vendor formats: Shopify, Mailgun, Supabase, OpenRouter,
  Atlassian, Airtable, HubSpot, New Relic, WooCommerce, PayPal, age, Twitch, Meta,
  and PGP private-key blocks.
- A hand-labelled, real-shaped accuracy set (`redteam/labelled.mjs`): 22 positives and
  24 negatives shaped like code, config, logs and chat, wired into the test suite.
  It scores 22/22 found with 0/24 false alarms. Synthetic and hand-labelled only;
  see LIMITATIONS.md.
- `CONTRIBUTING.md` and `CODE_OF_CONDUCT.md`.

### Changed
- Benchmarks rerun on the current corpus: 100.0% found on 34 ruled formats, 100% email,
  5.8% false alarms over 25 look-alike kinds (synthetic, seeded, reproducible), with
  gitleaks measured on the same samples.

## 0.1.2 (2026-12-10)

### Fixed
- A passphrase that happens to contain the word "password" is found again. Only values that
  read as a field label ("Enter your password", "Hardcoded password") are skipped.
- `PASS=…` at the start of a line (.env, shell) is reported as a password. `"PASS": "FAIL"` still is not.
- A bare `sk-` key with no digits is found when it is 32+ characters, random-cased and does not read as CamelCase.
  Most CamelCase class names are no longer reported; one built from many one-letter words can still be (see
  LIMITATIONS.md).
- Integrity hashes (exactly `sha256-` + 44, `sha384-` + 64 or `sha512-` + 88 characters, in lockfiles, `package.json`
  copies and `<script integrity>`) are no longer reported as "Possible secret". A secret written in that shape is not
  reported either: see LIMITATIONS.md.
- Twilio account SIDs (`AC` + 32 hex) are never reported as "Possible secret": they are identifiers.
- `redteam/evasion.mjs` refuses an adapter that reports no positions (such as the presence-scan adapter) instead of
  printing a matrix in which everything "leaked".

### Added
- Rules for Twilio API keys (`SK` + 32 hex) and Azure storage account keys (`AccountKey=…`, spaces around `=`
  allowed).

## 0.1.1 (2026-12-09)

### Documentation
- The README now leads with what the tool does for a coding agent, and installing it in Claude Code comes first.
- The benchmarks now measure this package: `node redteam/bench.mjs` (synthetic, seeded, reproducible), with gitleaks
  on the same samples. The earlier table measured a different product.

### Fixed
- `sk-` followed by letters only (a CSS class or a slug such as `sk-buttonprimary`) is no longer reported as an
  API key. A bare `sk-` key now needs 20 or more characters mixing digits and letters, as real ones do.
- Email addresses at the documentation domains (example.com, example.org, example.net, `.example`) are no longer
  reported: they can never reach a person.
- A key named only `PASS`, and a value that is a label ("Hardcoded password"), are no longer reported as passwords.
- `push-guard install` checks the hooks folder first. When `core.hooksPath` is not a folder, or points outside the
  repository where other repositories may share it, it says so and changes nothing (`--force` to install there
  anyway). Before, it failed with `EEXIST` after copying the program, or wrote to the shared folder without saying so.
- The repository scans clean with its own rules, and a test keeps it that way.

## 0.1.0 (2026-12-09)

First release of `redoubt-cli`, the free, visibility-only tier of Redoubt.

### Added
- `redoubt-cli scan`: presence scan of files, folders or standard input. Reports category, count and file:line.
- `redoubt-cli init` and `init --remove`: observational Claude Code hook for prompts and tool calls.
- GitHub Action (`action.yml`) and pre-commit hook (`.pre-commit-hooks.yaml`) that report and never fail.
- Email address detection in `redoubt-cli`.
- Benchmarks and limitations documents.
- Claude Code plugin (`.claude-plugin/`, `hooks/hooks.json`, `skills/redoubt-scan/`): the same hook as `init`
  for every project, and a skill that scans a project, files, the staged diff or unpushed commits on request.
- Secret formats: AWS temporary (STS) access key ids, Databricks, DigitalOcean and PyPI tokens.
- Passwords and Basic-auth credentials typed by their key: `"db_password": "..."`, `DB_PASSWORD_B64=...`,
  `basic_auth: ...`, `Authorization: Basic ...`.

### Changed
- push-guard now only reports. It no longer prompts, stops a commit or push, or fails CI, and the
  `PUSH_GUARD=allow` and `PUSH_GUARD_ALLOW_REASON` variables no longer do anything.
- Output no longer includes masked values or vendor names.
- `check-agent-tokens` reports a count and location, and always exits 0.

### Fixed
- A private key is now recognised by its first line when text is read line by line.
- The quote trim on password values was quadratic on long runs of quotes or brackets (the CI ReDoS check failed).
- Text with no newline was cut into pieces in quadratic time: 10 MB on one line took 18 s, so the hook timed out on
  very large prompts. It now takes about 0.3 s.
- Documentation placeholders (`ghp_` plus one repeated character, `xoxb-your-bot-token-here`, `sk_live_000...`) are
  no longer reported as keys.
