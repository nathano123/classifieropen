# Publishing checklist (manual)

Nothing here has been run. Do it by hand, in order.

## Before
- [ ] Put the real waitlist / contact link in `README.md` (the "Full product" line points to Issues until then).
- [ ] Check the benchmark rows in `README.md` and `docs/BENCHMARKS.md`: holdout and development tier stay side by side.
- [ ] Review and merge the release branch into `main`.
- [ ] `npm test` passes on a clean clone; CI is green.
- [ ] `npm pack --dry-run` lists only `cli/`, the rules, `chunked-detect/chunks.mjs`, the docs, `README.md`,
      `CHANGELOG.md`, `LICENSE`, `package.json`.
- [ ] `npm view redoubt-cli` still says 404 (name free). Fallback name: `redoubt-dlp`.

## npm
Provenance can only be made by a CI run with OIDC, not from a laptop. `.github/workflows/publish.yml` does it.

- [ ] `npm login`, with two-factor authentication on.
- [ ] First release: create a granular access token that can publish, and add it to the repository as the secret
      `NPM_TOKEN`.
- [ ] Set the date in `CHANGELOG.md`, then tag: `git tag v0.1.0 && git push origin v0.1.0`.
- [ ] Actions tab, **publish**, **Run workflow**, on the tag `v0.1.0`. It runs
      `npm publish --provenance --access public`.
- [ ] After the first release: on npmjs.com add this repository and `publish.yml` as a trusted publisher, then delete the
      token and the secret. (Trusted publishing needs npm 11.5.1 or newer; the workflow installs it.)

## Verify provenance
- [ ] https://www.npmjs.com/package/redoubt-cli shows a **Provenance** section with a check mark, naming this
      repository, the commit and the workflow run.
- [ ] In an empty folder: `npm install redoubt-cli && npm audit signatures` reports a verified attestation.
- [ ] `npx redoubt-cli@0.1.0 scan .` works on a machine that has never seen the repository.
- [ ] The npm version badge and the README images show on GitHub and npm.

## After
- [ ] In a test repository, try the Action snippet and the pre-commit snippet from the README against `v0.1.0`.

## GitHub settings
- [ ] Topics (paste one by one, or as a list):
      `secret-detection secret-scanning claude-code claude-code-plugin ai-agents agent-security git-hooks redos red-team security-tools`
- [ ] Social preview image (1280 x 640): **still needed**, Settings, General, Social preview.
- [ ] Settings, Code security: turn on **Private vulnerability reporting** (`SECURITY.md` relies on it).
