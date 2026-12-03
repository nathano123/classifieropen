# Changelog

## 0.1.0 (not yet released)

First release of `redoubt-cli`, the free, visibility-only tier of Redoubt.

### Added
- `redoubt-cli scan`: presence scan of files, folders or standard input. Reports category, count and file:line.
- `redoubt-cli init` and `init --remove`: observational Claude Code hook for prompts and tool calls.
- GitHub Action (`action.yml`) and pre-commit hook (`.pre-commit-hooks.yaml`) that report and never fail.
- Email address detection in `redoubt-cli`.
- Benchmarks and limitations documents.

### Changed
- push-guard now only reports. It no longer prompts, stops a commit or push, or fails CI, and the
  `PUSH_GUARD=allow` and `PUSH_GUARD_ALLOW_REASON` variables no longer do anything.
- Output no longer includes masked values or vendor names.
- `check-agent-tokens` reports a count and location, and always exits 0.

### Fixed
- A private key is now recognised by its first line when text is read line by line.
