# Benchmarks

Everything on this page measures **this package**, `redoubt-cli` 0.1.0, and can be reproduced from this repository.
The comparison runs gitleaks 8.30.1 on exactly the same samples.

```bash
node redteam/bench.mjs                # redoubt-cli only, nothing to install
node redteam/bench.mjs --gitleaks     # also gitleaks, if it is on your PATH
```

Measured 2026-12-09, Node 22, macOS.

## How to read the accuracy numbers

- **The data is synthetic.** Values are generated from a fixed seed (`0xC0FFEE`) in the shape each vendor documents,
  and placed in four contexts: bare, inside a sentence, inside JSON, and on a `.env` line. That is 100 values per
  format and context. It measures whether the rules cover the format, **not** how the tool does on real code or
  real prompts, where keys sit in messier text.
- **"Found"** means the tool reported anything on the sample. **"False alarm"** means it reported anything on a
  look-alike that is not a secret: hashes, UUIDs, ids, documentation placeholders and the like, 200 of each kind.
- **The two tools aim at different things.**
  - redoubt-cli also reports email addresses and passwords, and it has a **"Possible secret"** category: any
    random-looking string, reported on purpose so an unknown key format is still seen. That category is where most of
    its false alarms come from, so a second column shows the numbers without it.
  - gitleaks covers many more vendor formats than this package and aims for few false alarms. It does not look for
    email addresses.
- **There is no real-world, hand-labelled measurement yet.**

## Accuracy: summary

| | redoubt-cli | redoubt-cli without "Possible secret" | gitleaks |
|---|---|---|---|
| Found: secret formats redoubt-cli has rules for (24 formats) | 99.9% | 95.7% | 87.2% |
| Found: email addresses | 100.0% | 100.0% | 0.0% |
| Found: formats without a redoubt-cli rule (2) | 28.0% | 0.0% | 96.8% |
| False alarms on look-alikes (17 kinds) | 17.9% | 5.9% | 0.0% |

## Found, per format (all contexts)

| Format | redoubt-cli | redoubt-cli without "Possible secret" | gitleaks |
|---|---|---|---|
| AWS access key id | 100.0% | 100.0% | 100.0% |
| AWS temporary key id | 100.0% | 100.0% | 100.0% |
| AWS secret key (named) | 99.8% | 98.3% | 94.0% |
| GitHub token (classic) | 100.0% | 100.0% | 100.0% |
| GitHub fine-grained token | 100.0% | 100.0% | 100.0% |
| GitLab token | 100.0% | 100.0% | 100.0% |
| OpenAI key | 100.0% | 100.0% | 98.5% |
| Anthropic key | 100.0% | 100.0% | 100.0% |
| Stripe secret key | 100.0% | 100.0% | 100.0% |
| Slack bot token | 100.0% | 100.0% | 100.0% |
| Slack webhook URL | 100.0% | 100.0% | 100.0% |
| Google API key | 100.0% | 97.5% | 100.0% |
| npm token | 100.0% | 100.0% | 100.0% |
| Hugging Face token | 100.0% | 100.0% | 100.0% |
| SendGrid key | 100.0% | 100.0% | 100.0% |
| Databricks token | 100.0% | 100.0% | 100.0% |
| DigitalOcean token | 100.0% | 100.0% | 100.0% |
| PyPI token | 100.0% | 100.0% | 100.0% |
| JWT | 100.0% | 100.0% | 100.0% |
| Private key (PEM block) | 100.0% | 100.0% | 100.0% |
| Postgres URL with password | 100.0% | 100.0% | 0.0% |
| Password in code (quoted) | 100.0% | 100.0% | 0.0% |
| Password key in config | 100.0% | 100.0% | 0.0% |
| Generic secret (named) | 98.8% | 0.0% | 99.8% |
| Email address | 100.0% | 100.0% | 0.0% |
| Twilio API key (no rule) | 1.0% | 0.0% | 100.0% |
| Azure storage key (no rule) | 55.0% | 0.0% | 93.5% |

## Found, per context (formats redoubt-cli has rules for)

| Context | redoubt-cli | redoubt-cli without "Possible secret" | gitleaks |
|---|---|---|---|
| bare | 100.0% | 95.9% | 83.6% |
| sentence | 100.0% | 95.7% | 83.7% |
| json | 99.8% | 95.9% | 83.7% |
| env | 100.0% | 95.8% | 83.8% |

## False alarms, per look-alike

| Look-alike | redoubt-cli | redoubt-cli without "Possible secret" | gitleaks |
|---|---|---|---|
| UUID | 0.0% | 0.0% | 0.0% |
| git commit SHA | 0.0% | 0.0% | 0.0% |
| SHA-256 digest | 0.0% | 0.0% | 0.0% |
| docker image digest | 0.0% | 0.0% | 0.0% |
| npm integrity hash | 55.5% | 0.0% | 0.0% |
| semver | 0.0% | 0.0% | 0.0% |
| AWS ARN | 0.0% | 0.0% | 0.0% |
| URL with an id | 0.0% | 0.0% | 0.0% |
| password from env | 0.0% | 0.0% | 0.0% |
| password label in prose | 0.0% | 0.0% | 0.0% |
| password hint key | 0.0% | 0.0% | 0.0% |
| noreply email | 0.0% | 0.0% | 0.0% |
| documentation email | 0.0% | 0.0% | 0.0% |
| placeholder key | 0.0% | 0.0% | 0.0% |
| CSS class sk-… | 100.0% | 100.0% | 0.0% |
| base64 blob (48 chars) | 50.0% | 0.0% | 0.0% |
| mixed-case id (32 chars) | 98.0% | 0.0% | 0.0% |

### What the gaps mean

- **`sk-` + letters (a CSS class or slug), 100% false alarms.** The rule for old-style OpenAI keys
  (`sk-` + 10 or more letters and digits) is too loose. This is a known issue to fix.
- **npm integrity hashes, base64 blobs, 32-character ids.** These are reported as "Possible secret", by design (see
  above). Lockfiles are skipped by name; the same hashes elsewhere are not.
- **Twilio and Azure keys.** There is no rule for them in this package. The "Possible secret" category catches about
  half of the Azure keys and almost none of the Twilio keys.
- **Passwords, Postgres URLs with a password, email addresses.** gitleaks has no rule for them in its default
  configuration, which is why it shows 0% there.

## Speed

`node redteam/stress-size.mjs --adapter redteam/adapters/redoubt-presence.mjs --sizes 1000000,10000000`, whole text
in one call, on a 2020 MacBook Pro (Intel i7, 4 cores):

| Input | 1 MB | 10 MB |
|---|---|---|
| Prose, many lines | 35 ms | 343 ms |
| One long line (base64-like, no newline) | 24 ms | 205 ms |
| CSV with names, emails and phone numbers | 151 ms | 1,317 ms |
| Unicode mix (Hebrew, emoji, zero-width characters) | 31 ms | 231 ms |

The Claude Code hook reads at most 20 MB per prompt or tool call and has a 10 second timeout. If it runs out of time,
the prompt goes through unchecked: the hook never blocks.

## What we do not claim

- No accuracy figure on real, hand-labelled data.
- No claim that it catches every format: see [LIMITATIONS.md](LIMITATIONS.md) for formats it misses and known ways
  past it.
