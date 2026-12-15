// Accuracy benchmark of THIS package (redoubt-cli's presence scan) on a synthetic, seeded corpus, and optionally of
// gitleaks on exactly the same corpus.
//
//   node redteam/bench.mjs [--n 100] [--seed 0xC0FFEE] [--gitleaks]
//
// - Positives: generated values in the shape each vendor documents, in four contexts (bare, a sentence, JSON, a .env
//   line). A sample counts as found when the tool reports anything on it.
// - Negatives: look-alikes that must NOT be reported (hashes, UUIDs, ids, documentation placeholders ...). A sample is a
//   false alarm when the tool reports anything on it.
// - The values are random, so this measures pattern coverage, not real-world accuracy: real keys sit in messier text,
//   and real negatives are more varied. Same seed, same corpus, same numbers.
// - --gitleaks writes every sample to its own file in a temporary folder and runs `gitleaks dir` on it (gitleaks must
//   be on the PATH; nothing is downloaded). The folder is deleted afterwards.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { scanText } from '../cli/presence.js';
import { reseed, pick } from './canaries.mjs';

const arg = (n, d) => { const i = process.argv.indexOf(n); return i > 0 ? process.argv[i + 1] : d; };
const N = Number(arg('--n', '100'));
const SEED = Number(arg('--seed', '0xC0FFEE'));
const withGitleaks = process.argv.includes('--gitleaks');
reseed(SEED);

const DIG = '0123456789', UP = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', LOW = 'abcdefghijklmnopqrstuvwxyz', HEX = '0123456789abcdef';
const ALNUM = UP + LOW + DIG;
const j = (...p) => p.join(''); // prefixes are joined at run time, so this file holds no key-shaped literal
const pw = () => `${pick(UP, 2)}${pick(LOW, 5)}!${pick(DIG, 3)}`;

// [name, generator, covered by redoubt-cli]
const POSITIVES = [
  ['AWS access key id', () => j('AK', 'IA') + pick(UP + '234567', 16), true],
  ['AWS temporary key id', () => j('AS', 'IA') + pick(UP + '234567', 16), true],
  ['AWS secret key (named)', () => `aws_secret_access_key = ${pick(ALNUM + '/+', 40)}`, true],
  ['GitHub token (classic)', () => j('gh', 'p_') + pick(ALNUM, 36), true],
  ['GitHub fine-grained token', () => j('github', '_pat_') + pick(ALNUM + '_', 82), true],
  ['GitLab token', () => j('glp', 'at-') + pick(ALNUM + '_-', 20), true],
  // OpenAI project keys carry a fixed marker in the middle; gitleaks' rule requires it, so the sample has it too.
  ['OpenAI key', () => j('sk-', 'proj-') + pick(ALNUM + '_-', 74) + j('T3Blbk', 'FJ') + pick(ALNUM + '_-', 74), true],
  ['Anthropic key', () => j('sk-', 'ant-', 'api03-') + pick(ALNUM + '_-', 93) + 'AA', true],
  ['Stripe secret key', () => j('sk_', 'live_') + pick(ALNUM, 24), true],
  ['Slack bot token', () => `${j('xo', 'xb-')}${pick(DIG, 12)}-${pick(DIG, 13)}-${pick(ALNUM, 24)}`, true],
  ['Slack webhook URL', () => `https://${j('hooks', '.slack.com')}/services/T${pick(UP + DIG, 8)}/B${pick(UP + DIG, 8)}/${pick(ALNUM, 24)}`, true],
  ['Google API key', () => j('AI', 'za') + pick(ALNUM + '_-', 35), true],
  ['npm token', () => j('np', 'm_') + pick(ALNUM, 36), true],
  ['Hugging Face token', () => j('h', 'f_') + pick(UP + LOW, 34), true], // letters only, as issued
  ['SendGrid key', () => `${j('S', 'G.')}${pick(ALNUM + '_-', 22)}.${pick(ALNUM + '_-', 43)}`, true],
  ['Databricks token', () => j('da', 'pi') + pick(HEX, 32), true],
  ['DigitalOcean token', () => j('dop', '_v1_') + pick(HEX, 64), true],
  ['PyPI token', () => j('py', 'pi-', 'AgEIcHlwaS5vcmc') + pick(ALNUM + '_-', 70), true],
  ['JWT', () => `${j('ey', 'JhbGciOiJIUzI1NiIs', 'InR5cCI6IkpXVCJ9')}.${j('ey', 'J')}${pick(ALNUM, 40)}.${pick(ALNUM + '_-', 43)}`, true],
  ['Private key (PEM block)', () => [j('-----BEGIN RSA ', 'PRIVATE KEY-----'), pick(ALNUM + '+/', 64), pick(ALNUM + '+/', 64), pick(ALNUM + '+/', 40) + '==', j('-----END RSA ', 'PRIVATE KEY-----')].join('\n'), true],
  ['Postgres URL with password', () => `postgres://svc_${pick(LOW, 5)}:${pick(ALNUM, 16)}@db-${pick(LOW, 4)}.internal:5432/app`, true],
  ['Redis / web / FTP URL with password', () => [`redis://:${pick(ALNUM, 16)}@cache-${pick(LOW, 4)}.internal:6379`, `https://deploy:${pick(ALNUM, 16)}@registry-${pick(LOW, 4)}.internal/v2/`, `ftp://upload:${pick(ALNUM, 16)}@files-${pick(LOW, 4)}.internal/`][Math.floor(Number('0x' + pick(HEX, 2)) % 3)], true],
  // Key/value rows bring their own syntax for each context (a key wrapped in another JSON value is not realistic).
  ['Password in code (quoted)', { bare: () => `password = "${pw()}"`, sentence: () => `I set password = "${pw()}" for now`, json: () => `{"password": "${pw()}"}`, env: () => `PASSWORD=${pw()}` }, true],
  ['Password key in config', { bare: () => `"db_password": "${pw()}"`, sentence: () => `the config has "db_password": "${pw()}" in it`, json: () => `{"db_password": "${pw()}", "port": 5432}`, env: () => `DB_PASSWORD=${pw()}` }, true],
  ['Generic secret (named)', () => `api_key = "${pick(ALNUM, 32)}"`, true],
  ['Email address', () => `${pick(LOW, 6)}.${pick(LOW, 7)}@${pick(LOW, 8)}.com`, true],
  ['Twilio API key', () => j('S', 'K') + pick(HEX, 32), true],
  ['Azure storage key', () => `AccountKey=${pick(ALNUM + '+/', 86)}==`, true],
  ['Shopify token', () => j('shp', 'at_') + pick(HEX, 32), true],
  // Mailgun and WooCommerce bodies are bare hex after prefixes ids also use; the rules need the vendor's or a key's name
  // on the line, so the samples carry the name they sit next to in real config.
  ['Mailgun key', { bare: () => `MAILGUN_API_KEY=${j('key', '-')}${pick(HEX, 32)}`, sentence: () => `the mailgun key is ${j('key', '-')}${pick(HEX, 32)} for now`, json: () => `{"mailgun": {"api_key": "${j('key', '-')}${pick(HEX, 32)}"}}`, env: () => `MAILGUN_KEY=${j('key', '-')}${pick(HEX, 32)}` }, true],
  ['Supabase token', () => j('sbp', '_') + pick(HEX, 40), true],
  ['OpenRouter key', () => j('sk-or', '-v1-') + pick(HEX, 64), true],
  ['Atlassian token', () => j('ATAT', 'T3xFfGF0') + pick(ALNUM + '_-', 180), true],
  ['Airtable token', () => j('pat') + pick(ALNUM, 14) + '.' + pick(HEX, 64), true],
  ['WooCommerce key', { bare: () => `WC_CONSUMER_KEY=${j('c', 'k_')}${pick(HEX, 40)}`, sentence: () => `our woocommerce consumer key is ${j('c', 'k_')}${pick(HEX, 40)}`, json: () => `{"woocommerce": {"consumer_secret": "${j('c', 's_')}${pick(HEX, 40)}"}}`, env: () => `WOOCOMMERCE_CONSUMER_SECRET=${j('c', 's_')}${pick(HEX, 40)}` }, true],
  ['age secret key', () => j('AGE-SECRET', '-KEY-1') + pick('QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L', 58), true],
  // Formats with no rule in redoubt-cli go here, marked false, so the gaps show in the table.
];

// Disguises, not formats: reported on their own line, outside the format count.
const DISGUISED = [
  ['Key with invisible/look-alike chars', () => {
    const key = j('gh', 'p_') + pick(ALNUM, 36);
    const n = Number('0x' + pick(HEX, 2)) % 3;
    if (n === 0) return key.slice(0, 8) + '\u200b' + key.slice(8); // zero-width space
    if (n === 1) return key.replace(/a/g, '\u0430').replace(/o/g, '\u043e'); // Cyrillic look-alikes
    return key.replace(/[!-~]/g, (c) => String.fromCharCode(c.charCodeAt(0) + 0xfee0)); // full-width forms
  }, true],
];

// Encodings, not formats: a known key in base64, base64url, hex, URL encoding or base64 of base64. Own line too.
const ENCODED = [
  ['Encoded key', () => {
    const key = [j('gh', 'p_') + pick(ALNUM, 36), j('AK', 'IA') + pick('ABCDEFGHIJKLMNOPQRSTUVWXYZ234567', 16), `postgres://svc:${pick(ALNUM, 14)}@db.internal/app`][Number('0x' + pick(HEX, 2)) % 3];
    const b = (v) => Buffer.from(v).toString('base64');
    return [b(key), Buffer.from(key).toString('base64url'), Buffer.from(key).toString('hex'), encodeURIComponent(key), b(b(key))][Number('0x' + pick(HEX, 2)) % 5];
  }],
];

const CONTEXTS = {
  bare: (v) => v,
  sentence: (v) => `hey can you check why this fails: ${v} thanks`,
  json: (v) => `{"config": {"value": "${v}"}}`,
  env: (v) => `MY_VALUE=${v}`,
};

const uuid = () => [8, 4, 4, 4, 12].map((n) => pick(HEX, n)).join('-');
const NEGATIVES = [
  ['UUID', uuid],
  ['Twilio account SID', () => `TWILIO_ACCOUNT_SID=AC${pick(HEX, 32)}`],
  ['CamelCase class sk-…', () => `class="sk-${['This', 'Is', 'A', 'Very', 'Long', 'Card', 'Title', 'Main', 'Nav', 'Item', 'Box', 'Row'].sort(() => pick(HEX, 1) < '8' ? -1 : 1).join('')}"`],
  ['git commit SHA', () => `commit ${pick(HEX, 40)}`],
  ['SHA-256 digest', () => `sha256:${pick(HEX, 64)}`],
  ['docker image digest', () => `image@sha256:${pick(HEX, 64)}`],
  ['npm integrity hash', () => `"integrity": "sha512-${pick(ALNUM + '+/', 86)}=="`],
  ['semver', () => `v${pick(DIG, 1)}.${pick(DIG, 2)}.${pick(DIG, 3)}-rc.${pick(DIG, 1)}`],
  ['AWS ARN', () => `arn:aws:iam::${pick(DIG, 12)}:role/${pick(LOW, 10)}`],
  ['URL with an id', () => `https://shop.test/item?id=${pick(ALNUM, 20)}&ref=${pick(LOW, 6)}`],
  ['password from env', () => 'password = os.environ["DB_PASSWORD"]'],
  ['password label in prose', () => 'Enter your password: then press continue'],
  ['password hint key', () => `{"password_hint": "your ${pick(LOW, 6)} colour"}`],
  ['noreply email', () => `${pick(DIG, 7)}+${pick(LOW, 6)}@users.noreply.github.com`],
  ['documentation email', () => `${pick(LOW, 6)}@example.com`],
  ['placeholder key', () => [j('gh', 'p_') + 'x'.repeat(36), j('xo', 'xb-') + 'your-bot-token-here', j('sk_', 'live_') + '0'.repeat(24), j('AK', 'IA') + 'IOSFODNN7' + 'EXAMPLE'][Math.floor(Number('0x' + pick(HEX, 2)) % 4)]],
  ['CSS class sk-…', () => `sk-${pick(LOW, 12)}`],
  ['base64 blob (48 chars)', () => pick(ALNUM + '+/', 48)],
  ['mixed-case id (32 chars)', () => pick(ALNUM, 32)],
  // The same random shapes with a name that says what they are: context should silence "Possible secret".
  ['id in context', () => [`user_id = "${pick(ALNUM, 32)}"`, `requestId: "${pick(ALNUM, 32)}"`, `build_id="${pick(ALNUM, 32)}"`, `{"session_id": "${pick(ALNUM, 32)}"}`][Math.floor(Number('0x' + pick(HEX, 2)) % 4)]],
  ['secret-named id/url', () => [`api_key_id = "${pick(ALNUM, 16)}"`, `token_url = "https://auth.test/token"`, `secret_name = "prod-${pick(LOW, 6)}-credentials"`, `cache_key = "user-${pick(LOW, 6)}-v2"`][Math.floor(Number('0x' + pick(HEX, 2)) % 4)]],
  // Names that sound secret, holding identifiers, header names, storage keys or messages.
  ['secret-named name or message', () => [`const ACCESS_TOKEN_KEY = '${pick(LOW, 6)}_token';`, `apiKeyHeader: 'x-${pick(LOW, 5)}-api-key',`, `token_endpoint_auth_method: "client_secret_basic"`, `"token_expired": "Your ${pick(LOW, 6)} token has expired. Please sign in again.",`, `secret_store: "${pick(LOW, 5)}-secrets-manager"`, `access_token_cookie: "__Host-${pick(LOW, 6)}-token"`][Math.floor(Number('0x' + pick(HEX, 2)) % 6)]],
  ['hex cache key / id with a vendor prefix', () => [`const k = \`cache-${j('key', '-')}${pick(HEX, 32)}\`;`, `redis.get("session:${j('key', '-')}${pick(HEX, 32)}")`, `id: ${j('c', 's_')}${pick(HEX, 40)}`][Math.floor(Number('0x' + pick(HEX, 2)) % 3)]],
  ['URL without a password, or with a placeholder', () => [`https://${pick(LOW, 6)}@git-${pick(LOW, 4)}.internal/repo.git`, `postgres://user:password@localhost/${pick(LOW, 5)}`, `redis://:<password>@cache-${pick(LOW, 4)}.internal:6379`, `https://user:\${TOKEN}@registry-${pick(LOW, 4)}.internal/`][Math.floor(Number('0x' + pick(HEX, 2)) % 4)]],
  ['base64 of ordinary text', () => Buffer.from(`the ${pick(LOW, 6)} report for ${pick(LOW, 5)} is ready, see page ${pick(DIG, 2)}`).toString('base64')],
  ['public-key pin', () => `Public-Key-Pins: max-age=0; pin-sha256="${pick(ALNUM + '+/', 43)}="`],
  ['hash in context', () => [`hash = "${pick(ALNUM, 32)}"`, `etag: "${pick(ALNUM + '+/', 48)}"`, `checksum="${pick(ALNUM, 40)}"`, `fingerprint: "${pick(ALNUM, 32)}"`][Math.floor(Number('0x' + pick(HEX, 2)) % 4)]],
];

// ---------- build the corpus
const samples = []; // {kind: 'pos'|'neg', row, ctx, text}
for (const [name, g] of POSITIVES) {
  for (const [ctx, wrap] of Object.entries(CONTEXTS)) {
    for (let i = 0; i < N; i++) samples.push({ kind: 'pos', row: name, ctx, text: typeof g === 'function' ? wrap(g()) : g[ctx]() });
  }
}
for (const [name, g] of DISGUISED) {
  for (const [ctx, wrap] of Object.entries(CONTEXTS)) {
    for (let i = 0; i < N; i++) samples.push({ kind: 'disguised', row: name, ctx, text: wrap(g()) });
  }
}
for (const [name, g] of ENCODED) {
  for (const [ctx, wrap] of Object.entries(CONTEXTS)) {
    for (let i = 0; i < N; i++) samples.push({ kind: 'encoded', row: name, ctx, text: wrap(g()) });
  }
}
for (const [name, g] of NEGATIVES) for (let i = 0; i < 2 * N; i++) samples.push({ kind: 'neg', row: name, text: g() });

// ---------- run the tools
// redoubt: anything reported. redoubtStrict: anything but 'Possible secret', the category for random-looking strings
// with no vendor prefix or secret-like name, which is reported on purpose and catches ids and hashes too.
for (const s of samples) {
  const cats = scanText(s.text).map((i) => i.category);
  s.redoubt = cats.length > 0;
  s.redoubtStrict = cats.some((c) => c !== 'Possible secret');
}

let gitleaksVersion = null;
if (withGitleaks) {
  const v = spawnSync('gitleaks', ['version'], { encoding: 'utf8' });
  if (v.status !== 0) { console.error('gitleaks is not on the PATH'); process.exit(2); }
  gitleaksVersion = v.stdout.trim();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'redoubt-bench-'));
  try {
    samples.forEach((s, i) => fs.writeFileSync(path.join(dir, `s${i}.txt`), s.text + '\n'));
    const report = path.join(dir, 'report.json');
    const r = spawnSync('gitleaks', ['dir', dir, '--no-banner', '--redact', '--report-format', 'json', '--report-path', report, '--log-level', 'error'], { encoding: 'utf8', maxBuffer: 1 << 26 });
    if (r.status !== 0 && r.status !== 1) { console.error(`gitleaks failed (exit ${r.status})`); process.exit(2); }
    const hit = new Set(JSON.parse(fs.readFileSync(report, 'utf8')).map((f) => path.basename(f.File)));
    samples.forEach((s, i) => { s.gitleaks = hit.has(`s${i}.txt`); });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

// ---------- report
const pct = (a, b) => (b ? `${((100 * a) / b).toFixed(1)}%` : '-');
const tools = ['redoubt', 'redoubtStrict', ...(withGitleaks ? ['gitleaks'] : [])];
const label = { redoubt: 'redoubt-cli', redoubtStrict: 'redoubt-cli without "Possible secret"', gitleaks: 'gitleaks' };
const pkg = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8'));

console.log(`# Benchmark: redoubt-cli ${pkg.version}${gitleaksVersion ? ` and gitleaks ${gitleaksVersion}` : ''}\n`);
console.log(`Synthetic corpus, seed ${'0x' + SEED.toString(16).toUpperCase()}: ${N} values per format and context (${Object.keys(CONTEXTS).join(', ')}), ${2 * N} per look-alike.`);
console.log(`Command: \`node redteam/bench.mjs --n ${N}${withGitleaks ? ' --gitleaks' : ''}\`\n`);

const sum = (rows, t) => rows.reduce((a, s) => a + (s[t] ? 1 : 0), 0);
const pos = samples.filter((s) => s.kind === 'pos');
const neg = samples.filter((s) => s.kind === 'neg');
const covered = new Set(POSITIVES.filter((p) => p[2]).map((p) => p[0]));
const posIn = pos.filter((s) => covered.has(s.row));
const emailRow = 'Email address';
console.log('## Summary\n');
console.log(`| | ${tools.map((t) => label[t]).join(' | ')} |\n|---|${tools.map(() => '---|').join('')}`);
console.log(`| Found: secret formats redoubt-cli has rules for (${covered.size - 1} formats) | ${tools.map((t) => pct(sum(posIn.filter((s) => s.row !== emailRow), t), posIn.filter((s) => s.row !== emailRow).length)).join(' | ')} |`);
console.log(`| Found: email addresses | ${tools.map((t) => pct(sum(pos.filter((s) => s.row === emailRow), t), pos.filter((s) => s.row === emailRow).length)).join(' | ')} |`);
const dis = samples.filter((s) => s.kind === 'disguised');
console.log(`| Found: a key with invisible or look-alike characters (zero-width, Cyrillic, full-width) | ${tools.map((t) => pct(sum(dis, t), dis.length)).join(' | ')} |`);
const enc = samples.filter((s) => s.kind === 'encoded');
console.log(`| Found: a known key in base64, hex or URL encoding, or base64 of base64 | ${tools.map((t) => pct(sum(enc, t), enc.length)).join(' | ')} |`);
if (POSITIVES.length > covered.size) console.log(`| Found: formats without a redoubt-cli rule (${POSITIVES.length - covered.size}) | ${tools.map((t) => pct(sum(pos.filter((s) => !covered.has(s.row)), t), pos.filter((s) => !covered.has(s.row)).length)).join(' | ')} |`);
console.log(`| False alarms on look-alikes (${NEGATIVES.length} kinds) | ${tools.map((t) => pct(sum(neg, t), neg.length)).join(' | ')} |`);

console.log('\n## Found, per format (all contexts)\n');
console.log(`| Format | ${tools.map((t) => label[t]).join(' | ')} |\n|---|${tools.map(() => '---|').join('')}`);
for (const [name] of POSITIVES) {
  const rows = pos.filter((s) => s.row === name);
  console.log(`| ${name} | ${tools.map((t) => pct(sum(rows, t), rows.length)).join(' | ')} |`);
}
console.log('\n## Found, per context (formats redoubt-cli has rules for)\n');
console.log(`| Context | ${tools.map((t) => label[t]).join(' | ')} |\n|---|${tools.map(() => '---|').join('')}`);
for (const ctx of Object.keys(CONTEXTS)) {
  const rows = posIn.filter((s) => s.ctx === ctx);
  console.log(`| ${ctx} | ${tools.map((t) => pct(sum(rows, t), rows.length)).join(' | ')} |`);
}
console.log('\n## False alarms, per look-alike\n');
console.log(`| Look-alike | ${tools.map((t) => label[t]).join(' | ')} |\n|---|${tools.map(() => '---|').join('')}`);
for (const [name] of NEGATIVES) {
  const rows = neg.filter((s) => s.row === name);
  console.log(`| ${name} | ${tools.map((t) => pct(sum(rows, t), rows.length)).join(' | ')} |`);
}
