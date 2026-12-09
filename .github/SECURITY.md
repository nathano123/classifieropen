# Security policy

## Reporting a vulnerability

Please report privately: on this repository open the **Security** tab and choose **Report a vulnerability**. Do not
open a public issue for a vulnerability.

Include the version, your operating system and Node version, and steps to reproduce with **synthetic data only**.
Never send a real key, password or personal data. If a real secret was exposed, rotate it first.

You can expect a first reply within a week.

## What counts

- Redoubt printing, logging or storing a detected value
- any network connection made by the package, hooks or Action
- `init` or `init --remove` damaging settings
- the hook or the Action blocking or failing something
- input that makes a scan hang

A value the rules do not recognise is a known limit (see [docs/LIMITATIONS.md](../docs/LIMITATIONS.md)). Report those as
ordinary issues, with synthetic examples.

## Supported versions

The latest release.
