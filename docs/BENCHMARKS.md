# Benchmarks

Everything on this page measures **this package**, `redoubt-cli` 0.1.4 (the 0.1.3 numbers are
in the `v0.1.3` tag), and can be reproduced from this repository.
The comparison runs gitleaks 8.30.1 on exactly the same samples.

```bash
node redteam/bench.mjs                # redoubt-cli only, nothing to install
node redteam/bench.mjs --gitleaks     # also gitleaks, if it is on your PATH
```

Accuracy measured 2026-12-15, speed 2026-12-09; Node 22, macOS.

## How to read the accuracy numbers

- **The data is synthetic.** Values are generated from a fixed seed (`0xC0FFEE`) in the shape each vendor documents,
  and placed in four contexts: bare, inside a sentence, inside JSON, and on a `.env` line. That is 100 values per
  format and context. It measures whether the rules cover the format, **not** how the tool does on real code or
  real prompts, where keys sit in messier text.
- **"Found"** means the tool reported anything on the sample. **"False alarm"** means it reported anything on a
  look-alike that is not a secret: hashes, UUIDs, ids, documentation placeholders and the like, 200 of each kind.
- **The two tools aim at different things.**
  - redoubt-cli also reports email addresses and passwords, and it has a **"Possible secret"** category: any
    random-looking string, reported on purpose so an unknown key format is still seen. That category is where all of
    its false alarms come from, so a second column shows the numbers without it.
  - gitleaks covers many more vendor formats than this package and aims for few false alarms. It does not look for
    email addresses.
- **There is no real-world measurement yet.** `node redteam/labelled.mjs` runs a small hand-labelled set of
  real-shaped, still synthetic, snippets: a regression net, not an accuracy claim.
- **The overall false-alarm rate depends on which look-alikes are in the corpus.** Adding kinds the rules already
  handle lowers it without changing anything else. Read the per-look-alike table, not only the summary.

## Accuracy: summary

| | redoubt-cli | redoubt-cli without "Possible secret" | gitleaks |
|---|---|---|---|
| Found: secret formats redoubt-cli has rules for (35 formats) | 100.0% | 97.8% | 78.2% |
| Found: email addresses | 100.0% | 100.0% | 0.0% |
| Found: a key with invisible or look-alike characters (zero-width, Cyrillic, full-width) | 100.0% | 100.0% | 10.3% |
| Found: a known key in base64, hex or URL encoding, or base64 of base64 | 100.0% | 100.0% | 64.8% |
| False alarms on look-alikes (27 kinds) | 1.6% | 0.0% | 0.0% |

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
| Google API key | 100.0% | 100.0% | 100.0% |
| npm token | 100.0% | 100.0% | 100.0% |
| Hugging Face token | 100.0% | 100.0% | 100.0% |
| SendGrid key | 100.0% | 100.0% | 100.0% |
| Databricks token | 100.0% | 100.0% | 100.0% |
| DigitalOcean token | 100.0% | 100.0% | 100.0% |
| PyPI token | 100.0% | 100.0% | 100.0% |
| JWT | 100.0% | 100.0% | 100.0% |
| Private key (PEM block) | 100.0% | 100.0% | 100.0% |
| Postgres URL with password | 100.0% | 100.0% | 0.0% |
| Redis / web / FTP URL with password | 100.0% | 100.0% | 0.0% |
| Password in code (quoted) | 100.0% | 100.0% | 0.0% |
| Password key in config | 100.0% | 100.0% | 0.0% |
| Generic secret (named) | 99.0% | 25.0% | 99.0% |
| Email address | 100.0% | 100.0% | 0.0% |
| Twilio API key | 100.0% | 100.0% | 100.0% |
| Azure storage key | 100.0% | 100.0% | 97.0% |
| Shopify token | 100.0% | 100.0% | 100.0% |
| Mailgun key | 100.0% | 100.0% | 74.8% |
| Supabase token | 100.0% | 100.0% | 0.0% |
| OpenRouter key | 100.0% | 100.0% | 0.0% |
| Atlassian token | 100.0% | 100.0% | 100.0% |
| Airtable token | 100.0% | 100.0% | 0.0% |
| WooCommerce key | 100.0% | 100.0% | 74.8% |
| age secret key | 100.0% | 100.0% | 100.0% |

## Found, per context (formats redoubt-cli has rules for)

| Context | redoubt-cli | redoubt-cli without "Possible secret" | gitleaks |
|---|---|---|---|
| bare | 100.0% | 99.9% | 77.4% |
| sentence | 99.9% | 97.2% | 71.8% |
| json | 99.9% | 97.2% | 77.5% |
| env | 100.0% | 97.2% | 77.6% |

## False alarms, per look-alike

| Look-alike | redoubt-cli | redoubt-cli without "Possible secret" | gitleaks |
|---|---|---|---|
| UUID | 0.0% | 0.0% | 0.0% |
| Twilio account SID | 0.0% | 0.0% | 0.0% |
| CamelCase class sk-… | 0.0% | 0.0% | 0.0% |
| git commit SHA | 0.0% | 0.0% | 0.0% |
| SHA-256 digest | 0.0% | 0.0% | 0.0% |
| docker image digest | 0.0% | 0.0% | 0.0% |
| npm integrity hash | 0.0% | 0.0% | 0.0% |
| semver | 0.0% | 0.0% | 0.0% |
| AWS ARN | 0.0% | 0.0% | 0.0% |
| URL with an id | 0.0% | 0.0% | 0.0% |
| password from env | 0.0% | 0.0% | 0.0% |
| password label in prose | 0.0% | 0.0% | 0.0% |
| password hint key | 0.0% | 0.0% | 0.0% |
| noreply email | 0.0% | 0.0% | 0.0% |
| documentation email | 0.0% | 0.0% | 0.0% |
| placeholder key | 0.0% | 0.0% | 0.0% |
| CSS class sk-… | 0.0% | 0.0% | 0.0% |
| base64 blob (48 chars) | 44.0% | 0.0% | 0.0% |
| mixed-case id (32 chars) | 0.0% | 0.0% | 0.0% |
| id in context | 0.0% | 0.0% | 0.0% |
| secret-named id/url | 0.0% | 0.0% | 0.0% |
| secret-named name or message | 0.0% | 0.0% | 0.0% |
| hex cache key / id with a vendor prefix | 0.0% | 0.0% | 0.0% |
| URL without a password, or with a placeholder | 0.0% | 0.0% | 0.0% |
| base64 of ordinary text | 0.0% | 0.0% | 0.0% |
| public-key pin | 0.0% | 0.0% | 0.0% |
| hash in context | 0.0% | 0.0% | 0.0% |

### What the gaps mean

- **Base64 blobs of 40 characters and more.** These are reported as "Possible secret", by design (see above): a
  long random-looking string with no vendor prefix cannot be told apart from an unknown key. Under 40 characters
  (32-character mixed-case ids, for example) a string needs a secret-like word next to it, since 0.1.4. This is the noise you will
  see most. Integrity hashes (`sha512-…`) are recognised and not reported.
- **An encoded key** (base64, base64url, hex, URL encoding, base64 of base64) is decoded and checked again, since
  0.1.4, two layers at most: three layers, or another encoding, is not found. Before that, only the base64 forms of
  long keys were seen, and only as "Possible secret" (49.5% of this line, 13.8% by name).
- **A key with invisible or look-alike characters** (zero-width, Cyrillic look-alikes, full-width forms) is a disguise,
  not a format, so it has its own line. Other disguises still work: see [LIMITATIONS.md](LIMITATIONS.md).
- **Mailgun and WooCommerce keys** are bare hex after prefixes that ids also use, so the rules need the vendor's name or
  a key name on the line, and the samples carry one. A bare `key-` plus 32 hex characters with no such name is not
  reported.
- **Formats with no rule.** Every format in this corpus now has a rule. Formats outside it (many vendors gitleaks
  covers) are found only when they look random enough to be a "Possible secret".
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
