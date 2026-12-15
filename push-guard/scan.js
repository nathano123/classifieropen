// push-guard scanner: finds secrets in code that is about to leave the developer's machine.
//
// detectors/secrets.js finds vendor keys, private keys, JWTs, connection strings, passwords and high-entropy tokens;
// this file adds the patterns that matter in source code (more vendor key formats, AWS secret keys, Slack webhooks),
// sensitive file names (.env, *.pem, id_rsa ...) and the rules that keep false alarms down in code.
// Pure functions, no I/O, so it is easy to test.

import { detectSecrets, isPlaceholderBody } from './detectors/secrets.js';
import { shannonEntropy } from './detectors/util.js';

// --- extra vendor formats (all "high": the prefix alone identifies a secret)
const EXTRA_KEY_PATTERNS = [
  ['Anthropic API key', /\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{20,}/g],
  ['OpenAI API key', /\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}/g],
  ['GitHub token', /\bgithub_pat_[A-Za-z0-9_]{40,}/g],
  ['GitLab token', /\bglpat-[A-Za-z0-9_-]{20,}/g],
  ['Stripe key', /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}/g],
  ['Slack webhook', /https:\/\/hooks\.slack\.com\/services\/T[A-Za-z0-9]+\/B[A-Za-z0-9]+\/[A-Za-z0-9]+/g],
  ['npm token', /\bnpm_[A-Za-z0-9]{36}\b/g],
  ['Hugging Face token', /\bhf_[A-Za-z0-9]{34,}\b/g],
  ['SendGrid key', /\bSG\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{30,}/g],
  ['Google OAuth secret', /\bGOCSPX-[A-Za-z0-9_-]{20,}/g],
  ['Twilio API key', /\bSK[0-9a-f]{32}\b/g],
  ['Azure storage key', /\bAccountKey\s{0,4}=\s{0,4}([A-Za-z0-9+/]{86}==)/g],
  // Files and diffs are read line by line, so a key block is recognised by its first line.
  ['Private key', /-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----/g],
  ['AWS secret key', /\baws_secret_access_key\b["']?\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})\b/gi],
  // Distinctive prefixes whose bodies are hex or lower-case, so the entropy detector cannot see them.
  ['Shopify token', /\bshp(?:at|ss|ca|pa)_[0-9a-f]{32}\b/g],
  // Mailgun and WooCommerce bodies are bare hex after a short prefix that ids also use (cache-key-<md5>, cs_<sha1>),
  // so these two also need the vendor's name or a key name on the line (CONTEXT_REQUIRED below).
  ['Mailgun key', /(?<![\w.:/-])key-[0-9a-f]{32}\b/g],
  ['Supabase token', /\bsbp_[0-9a-f]{40}\b/g],
  ['OpenRouter key', /\bsk-or-v1-[0-9a-f]{64}\b/g],
  ['Atlassian token', /\bATATT[A-Za-z0-9_=-]{100,}/g],
  ['Airtable token', /\bpat[A-Za-z0-9]{14}\.[0-9a-f]{64}\b/g],
  ['HubSpot token', /\bpat-(?:na1|eu1)-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/g],
  ['New Relic key', /\bNRA[AK]-[A-Z0-9]{27}\b/g],
  ['WooCommerce key', /\bc[ks]_[0-9a-f]{40}\b/g],
  ['PayPal access token', /\baccess_token\$production\$[A-Za-z0-9]{16}\$[0-9a-f]{32}\b/g],
  ['age secret key', /\bAGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}\b/g],
  ['Twitch OAuth token', /\boauth:[a-z0-9]{30}\b/g],
  ['Meta access token', /\bEAAB[A-Za-z0-9]{50,}/g],
  // Discord bot token: base64 of the bot's id, a 6-character timestamp, a 27-38 character HMAC, dot-separated.
  ['Discord bot token', /\b[MNO][A-Za-z\d_-]{23,25}\.[A-Za-z\d_-]{6}\.[A-Za-z\d_-]{27,38}(?![A-Za-z\d_-])/g],
];

const CONTEXT_REQUIRED = {
  'Mailgun key': /mailgun|\bmg[_-]|api[_-]?key|apikey|private[_-]?key/i,
  'WooCommerce key': /woo|\bwc[_-]|consumer[_-]?(?:key|secret)/i,
};

// --- vendor formats whose prefix is shared with ordinary words or hex ids: the body must also look random
// [kind, regex, prefix length, minimum Shannon entropy of the body]
const VENDOR_TOKENS = [
  // AWS temporary (STS) access key id. No digit required: about 1 in 28 random ids has none.
  ['AWS temporary access key', /(?<![A-Za-z0-9_])ASIA[A-Z0-9]{16}(?![A-Za-z0-9_])/g, 4, 2.5],
  ['Databricks token', /(?<![A-Za-z0-9_])dapi[a-f0-9]{32}(?:-\d)?(?![A-Za-z0-9_])/g, 4, 3.0],
  ['DigitalOcean token', /(?<![A-Za-z0-9_])dop_v1_[a-f0-9]{64,}(?![A-Za-z0-9_])/g, 7, 3.0],
  ['PyPI token', /(?<![A-Za-z0-9_])pypi-[A-Za-z0-9_-]{85,}/g, 5, 4.5],
];

const VENDOR_PREFIXES = /ASIA|dapi|dop_v1_|pypi-/;

// A body made of one short block repeated ("abcabcabc") is filler, not a key.
function repeatedBlock(body) {
  for (let p = 1; p <= 16; p++) {
    if (body.length < 2 * p) break;
    let same = true;
    for (let i = p; i < body.length && same; i++) same = body[i] === body[i - p];
    if (same) return true;
  }
  return false;
}

// --- key/value pairs (JSON, YAML, .env, ini, shell) whose KEY says the value is a password or Basic-auth credential:
// "db_password": "...", DB_PASSWORD_B64=..., adminPassword: ..., basic_auth: <base64 of user:pass>.
// Bounded quantifiers only, and a pair can start only at the start of a word, so this stays linear.
const KV_RE = /(?<![\w-])["']?([A-Za-z][\w.-]{0,40})["']?\s{0,4}[:=]\s{0,4}(?:"([^"\n]{1,160})"|'([^'\n]{1,160})'|([^\s"'`,;{}[\]]{1,160}))/g;
const PASSWORD_WORDS = new Set(['password', 'passwd', 'passphrase', 'pwd', 'pass']);
// keys about a password that do not hold one: password_hint, password_min_length, password_reset_url ...
const NOT_A_VALUE_WORDS = new Set(['hint', 'length', 'len', 'min', 'max', 'policy', 'reset', 'url', 'uri', 'link', 'path', 'file',
  'label', 'field', 'prompt', 'placeholder', 'required', 'expiry', 'expires', 'expiration', 'age', 'changed', 'regex', 'pattern',
  'rule', 'rules', 'strength', 'enabled', 'disabled', 'mode', 'type', 'format', 'id', 'env', 'var', 'name', 'key', 'command', 'cmd']);
const BASIC_KEY = /^(?:basic[_ .-]?auth|auth(?:orization)?|http[_.-]?auth|proxy[_.-]?auth(?:orization)?)$/i;
const BASIC_IN_TEXT = /\bBasic\s{1,4}([A-Za-z0-9+/]{8,200}={0,2})(?![A-Za-z0-9+/=])/g;
const VALUE_IS_REFERENCE = /^(?:\$\{?|%\(|<|\{\{|\[)|^(?:null|none|nil|true|false|undefined|n\/a|tbd|todo|changeme|\*+|x+)$/i;

const keyWords = (k) => k.replace(/([a-z\d])([A-Z])/g, '$1_$2').toLowerCase().split(/[_.-]+/).filter(Boolean);

// A label for a password field, not a password: "Hardcoded password", "Enter your password", "Your password here".
// A passphrase that merely contains the word ("my password is correcthorse...") is not a label.
const LABEL_START = /^(?:enter|confirm|type|your|new|current|old|wrong|invalid|incorrect|forgot|forgotten|reset|change|show|hide|repeat|re-?enter)\b/i;
function isPasswordLabel(v) {
  if (!/^[A-Za-z][A-Za-z' ]*[A-Za-z][:.…]*$/.test(v) || !/\s/.test(v) || v.split(/\s+/).length > 6) return false;
  return LABEL_START.test(v) || /\b(?:pass(?:word|wd|phrase)?|pwd)(?:\s+here)?[:.…]*$/i.test(v);
}

function passwordShaped(v) {
  if (v.length < 6 || v.length > 128 || VALUE_IS_REFERENCE.test(v)) return false;
  if (/^(?:https?:|www\.|[/~$%{<])/i.test(v)) return false; // a URL or a path
  if (/^[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}$/.test(v)) return false; // a host name
  if (/^\d{6,}$/.test(v)) return true;
  const classes = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((re) => re.test(v)).length;
  return classes >= 2 && !/^[a-z]+(?:-[a-z]+)*[.,!?]?$/.test(v); // lower-case words are words
}

// A key name that says the value is secret material, whatever its shape: api_key, access_token,
// client_secret, private_key, encryption_key... "key" alone does not count (sort_key, cache_key),
// and a not-a-value word (api_key_id, token_url, secret_name) vetoes it, except "key" itself.
const SECRET_NAME_WORDS = new Set(['token', 'secret', 'credential', 'credentials', 'apikey']);
const KEY_MODIFIERS = new Set(['api', 'private', 'encryption', 'signing', 'master', 'service', 'access', 'auth', 'consumer', 'app', 'client', 'session', 'webhook', 'jwt', 'shared', 'secret']);
function secretNamed(words) {
  if (words.some((w) => NOT_A_VALUE_WORDS.has(w) && w !== 'key')) return false;
  if (words.some((w) => SECRET_NAME_WORDS.has(w))) return true;
  return words.includes('key') && words.some((w) => KEY_MODIFIERS.has(w));
}
// A quoted value assigned to a secret-named key: a literal of plausible length that is not a
// placeholder, reference, URL, host name, label, or one repeated character.
function secretValueShaped(v) {
  if (v.length < 8 || v.length > 256 || VALUE_IS_REFERENCE.test(v) || KNOWN_FAKE.test(v)) return false;
  if (/^(?:https?:|www\.|[/~$%{<])/i.test(v)) return false;
  if (/^[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}$/.test(v)) return false;
  if (/^(.)\1+$/.test(v)) return false;
  if (/^[A-Za-z][A-Za-z /]*$/.test(v)) return false; // a display label: api_key: 'API key / token'
  if (wordLike(v)) return false;
  return passwordShaped(v) || v.length >= 12;
}

// Made of plain words, version tags and short numbers: an identifier, a header or storage-key name, a label or a
// message (ACCESS_TOKEN_KEY = 'access_token', 'x-goog-api-key', 'client_secret_basic', "Your token has expired."),
// not secret material. A part counts as a word if it is short, or long but pronounceable (vowels, no long consonant
// run): random letters rarely are.
const readsAsWord = (p) => { const vowels = (p.match(/[aeiouy]/gi) || []).length / p.length; return vowels >= 0.3 && !/[^aeiouy]{5}/i.test(p); };
function wordLike(v) {
  // Any language: messages are often translated ("Nieoczekiwany token. Czy chodziło o …").
  const parts = v.replace(/([a-z])([A-Z])/g, '$1 $2').split(/[\s\p{P}\p{S}]+/u).filter(Boolean);
  return parts.length > 0 && parts.every((p) => /^[vV]?\d{1,4}$/.test(p) ||
    (/^\p{L}+$/u.test(p) && (p.length <= 12 || /[^\x00-\x7f]/.test(p) || readsAsWord(p))));
}
// A secret-named value: an API key or token by name, otherwise a password-like secret (client_secret, signing key).
const API_NAME_WORDS = new Set(['api', 'apikey', 'token', 'access', 'consumer']);

// base64 of "user:password" (printable, a colon, a password of 3+ characters)
function basicCredential(v) {
  if (!/^[A-Za-z0-9+/]{8,}={0,2}$/.test(v)) return null;
  const d = Buffer.from(v, 'base64').toString('latin1');
  return /^[\x21-\x7e]{1,64}:[\x21-\x7e]{3,128}$/.test(d) ? d : null;
}

// The vendor prefix in EXTRA_KEY_PATTERNS, so a placeholder body ("sk_live_000...") can be recognised.
const EXTRA_PREFIX = /^(?:sk-ant-(?:api|admin)\d{2}-|sk-(?:proj|svcacct|admin)-|github_pat_|glpat-|[sr]k_(?:live|test)_|npm_|hf_|SG\.|GOCSPX-|SK)/;

const ENGINE_SUBTYPE_LABELS = {
  api_key: 'API key / token',
  private_key: 'Private key',
  connection_string: 'Connection string with password',
  jwt: 'JWT (access token)',
  password: 'Hardcoded password',
};

// Files that should almost never be pushed, whatever they contain.
const SENSITIVE_FILE_RULES = [
  [/(^|\/)\.env(\.[^/]*)?$/, '.env file (environment secrets)'],
  [/\.(pem|key|p12|pfx|jks|keystore|ppk)$/i, 'key / certificate file'],
  [/(^|\/)id_(rsa|dsa|ecdsa|ed25519)$/, 'SSH private key'],
  [/(^|\/)\.(netrc|pgpass|htpasswd)$/, 'credentials file'],
  [/(^|\/)(credentials|service[-_]?account[^/]*)\.json$/i, 'cloud credentials file'],
  [/(^|\/)\.aws\/credentials$/, 'AWS credentials file'],
  [/(^|\/)terraform\.tfstate(\.backup)?$/, 'Terraform state (often holds secrets)'],
  // Claude Code keeps sign-in and MCP OAuth tokens here in plain text on Linux and Windows (on macOS when the Keychain is
  // unavailable), and ~/.claude.json holds MCP server settings that often carry API keys. Both turn up in dotfile repos.
  [/(^|\/)\.credentials\.json$/, 'Claude Code sign-in tokens (.credentials.json)'],
  [/(^|\/)\.claude\.json$/, 'Claude Code user settings (can hold MCP server keys)'],
];
const SAFE_ENV_SUFFIX = /\.env\.(example|sample|template|dist|defaults?)$/i;

// Well-known documentation / test values that are not real secrets.
const KNOWN_FAKE = /EXAMPLE|example|dummy|DUMMY|fake|FAKE|placeholder|changeme|your[_-]?(api[_-]?)?(key|token|password|secret)|x{6,}|X{6,}|\*{4,}|<[^>]+>|\$\{[^}]+\}/;

// Files where long random-looking strings are normal (hashes, minified code).
const NOISY_FILE = /(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|Cargo\.lock|poetry\.lock|go\.sum|composer\.lock|Gemfile\.lock|\.min\.(js|css)|\.map|\.svg|\.snap)$/i;
const CONFIG_FILE = /(\.(env|ini|cfg|conf|properties|toml|ya?ml|json)$|(^|\/)\.env)/i;

// A secret-like word shortly before a value, without an assignment: "the token is X", "Authorization: Bearer X".
const NEAR_SECRET_WORD = /\b(?:secret|token|api[ _-]?key|apikey|access[ _-]?key|auth\w*|bearer|credentials?|private[ _-]?key|password|passwd|key)\b[^A-Za-z0-9]{0,4}(?:\w+[^A-Za-z0-9]{1,3}){0,2}$/i;

// Values next to "password =" that are code, not a literal secret.
const CODE_VALUE = /^(None|null|nil|undefined|true|false|""|''|os\.|process\.|env\.|getenv|System\.|config\.|settings\.|self\.|this\.|ENV\[|\$|\(|\[|\{|!|~|[A-Za-z_][A-Za-z0-9_]*\(|[A-Za-z_][A-Za-z0-9_.]*[,;)]?$)/;

export const ALLOW_MARKER = /push-guard:allow|pragma: allowlist secret|gitleaks:allow/i;

export function checkFileName(path) {
  if (SAFE_ENV_SUFFIX.test(path)) return null;
  for (const [re, why] of SENSITIVE_FILE_RULES) if (re.test(path)) return why;
  return null;
}

function maskValue(v) {
  const s = v.replace(/\s+/g, ' ');
  if (s.length <= 8) return s.slice(0, 2) + '*'.repeat(Math.max(s.length - 2, 3));
  return s.slice(0, 6) + '*'.repeat(Math.min(s.length - 8, 12)) + s.slice(-2);
}

// Strips quotes at the start and quotes, commas, semicolons and closing brackets at the end of a value. An index scan,
// not /^["'`]+|["'`,;)\]}]+$/g: that alternation retries the trailing run from every position, which is quadratic on a
// long run of quote or bracket characters (redteam/redos.mjs: 1.7 s at 50k characters).
const LEAD_TRIM = new Set(['"', "'", '`']);
const TRAIL_TRIM = new Set(['"', "'", '`', ',', ';', ')', ']', '}']);
export function trimValue(v) {
  let s = 0;
  let e = v.length;
  while (s < e && LEAD_TRIM.has(v[s])) s++;
  while (e > s && TRAIL_TRIM.has(v[e - 1])) e--;
  return v.slice(s, e);
}

function passwordLooksReal(rawValue, path) {
  const quoted = /^["'`]/.test(rawValue);
  const v = trimValue(rawValue);
  if (v.length < 6) return false;
  if (KNOWN_FAKE.test(v)) return false;
  if (quoted) return true; // a string literal
  // Bare value: a literal in .env / yaml / ini (unless it references a variable),
  // but in code it is a variable name, env lookup or call.
  if (CONFIG_FILE.test(path)) return !/^[$%{]/.test(rawValue);
  return !CODE_VALUE.test(rawValue);
}

// Prefilter: a necessary condition for any finding below, so most lines skip the full detector suite.
// Without it, per-line cost dominates on many-short-lines input (about 4.2 s per MB of "a\n" lines),
// and padding a hook prompt with a few MB of tiny lines pushes it past the 10 s hook timeout, so a key
// after the padding is never reported. Every detector needs one of these substrings (a vendor prefix,
// a password/auth key word, "Basic", a connection-string "://", a JWT "eyJ") or a 24+ character
// token run for the entropy detector. Lines under 10 characters cannot hold any finding (the shortest
// is a short password pair); lines under 20 can only hold a password/auth pair, a Basic
// credential, a connection string, or the shortest vendor formats (sk-live-/sk-test-, xox[baprs]-,
// sk_live_), since every other format is at least 20 characters.
const SHORT_COULD_MATCH = /pass|pwd|secret|basic|auth|token|api|key|:\/\//i;
const SHORT_VENDOR = /sk-(?:live|test)-|xox[baprs]-|sk_live_/;
const COULD_MATCH = /sk[-_]|rk_|github_pat_|glpat-|hooks\.slack|npm_|hf_|SG\.|GOCSPX-|SK[0-9a-f]|AccountKey|PRIVATE KEY|ASIA|dapi|dop_v1_|pypi-|Basic|AKIA|AIza|gh[pousr]_|xox[baprs]-|eyJ|:\/\/|shp(?:at|ss|ca|pa)_|key-[0-9a-f]|sbp_|ATATT|pat[A-Za-z0-9]{14}\.|pat-(?:na1|eu1)-|NRA[AK]-|c[ks]_[0-9a-f]|access_token\$|AGE-SECRET|oauth:|EAAB/;
const COULD_MATCH_I = /pass|pwd|secret|basic|auth|aws_secret|token|credential|key/i;
const ENTROPY_RUN = /[A-Za-z0-9+\/_-]{24,}/;
// The prefixes EXTRA_KEY_PATTERNS can start with (aws_secret_access_key is case-insensitive).
const EXTRA_TRIGGER = /sk[-_]|rk_|github_pat_|glpat-|hooks\.slack|npm_|hf_|SG\.|GOCSPX-|SK[0-9a-f]|AccountKey|PRIVATE KEY|aws_secret|shp(?:at|ss|ca|pa)_|key-[0-9a-f]|sbp_|ATATT|pat[A-Za-z0-9]{14}\.|pat-(?:na1|eu1)-|NRA[AK]-|c[ks]_[0-9a-f]|access_token\$|AGE-SECRET|oauth:|EAAB|\.[A-Za-z\d_-]{6}\.[A-Za-z\d_-]{27}/i;
function couldMatch(line) {
  if (line.length < 10) return false;
  if (line.length < 20) return SHORT_COULD_MATCH.test(line) || SHORT_VENDOR.test(line);
  return COULD_MATCH.test(line) || COULD_MATCH_I.test(line) || ENTROPY_RUN.test(line);
}

// Invisible and look-alike characters must not hide a key: zero-width and bidi controls are
// dropped, full-width forms fold to ASCII (NFKC), and Cyrillic/Greek homoglyphs map to the Latin
// letter they imitate (a Cyrillic а in a label still reads as that label). Only lines with
// non-ASCII characters pay for this. The normalized line is scanned; nothing is printed from it
// beyond the usual masked kind/category reporting.
const INVISIBLE = /[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufe00-\ufe0f\ufeff]/g;
const HOMOGLYPHS = {
  'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y', 'х': 'x', 'і': 'i', 'ј': 'j', 'ѕ': 's', 'һ': 'h', 'ԁ': 'd',
  'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X', 'І': 'I', 'Ј': 'J', 'Ѕ': 'S',
  'α': 'a', 'ο': 'o', 'ρ': 'p', 'τ': 't', 'υ': 'u', 'χ': 'x', 'ι': 'i', 'κ': 'k', 'ν': 'v',
};
const HOMOGLYPH_RE = new RegExp(`[${Object.keys(HOMOGLYPHS).join('')}]`, 'g');
export function normalizeForScan(line) {
  if (!/[^\x00-\x7f]/.test(line)) return line;
  return line.normalize('NFKC').replace(INVISIBLE, '').replace(HOMOGLYPH_RE, (c) => HOMOGLYPHS[c]);
}

// Scan one line of added code. Returns [{severity, kind, value}].
//   severity "block": a secret -> ask before pushing
//   severity "warn":  possible secret -> reported only
export function scanLine(line, path = '') {
  if (!line || line.length > 5000) return [];
  line = normalizeForScan(line);
  if (!couldMatch(line)) return [];
  if (ALLOW_MARKER.test(line)) return [];
  const results = [];
  const taken = [];
  const overlaps = (s, e) => taken.some(([a, b]) => s < b && e > a);
  const add = (severity, kind, s, e, value) => {
    if (overlaps(s, e)) return;
    if (KNOWN_FAKE.test(value)) return;
    taken.push([s, e]);
    results.push({ severity, kind, value: maskValue(value), start: s });
  };

  // Every extra vendor format is at least 24 characters (the shortest is sk_live_ plus 16)
  // and starts with one of the EXTRA_TRIGGER prefixes.
  if (line.length >= 24 && EXTRA_TRIGGER.test(line)) for (const [kind, re] of EXTRA_KEY_PATTERNS) {
    for (const m of line.matchAll(re)) {
      const value = m[1] ?? m[0];
      if (CONTEXT_REQUIRED[kind] && !CONTEXT_REQUIRED[kind].test(line)) continue;
      if (isPlaceholderBody(value.replace(EXTRA_PREFIX, ''))) continue;
      const s = m.index + m[0].length - value.length;
      add('block', kind, s, s + value.length, value);
    }
  }

  // Cheap prechecks first: most lines hold none of these prefixes, no "Basic" and no ":" or "=".
  if (VENDOR_PREFIXES.test(line)) for (const [kind, re, prefix, minEntropy] of VENDOR_TOKENS) {
    for (const m of line.matchAll(re)) {
      const body = m[0].slice(prefix);
      if (isPlaceholderBody(body) || repeatedBlock(body) || shannonEntropy(body) < minEntropy) continue;
      add('block', kind, m.index, m.index + m[0].length, m[0]);
    }
  }

  const noisy = NOISY_FILE.test(path);
  // Minified / generated code: random-looking strings are normal there, so "Possible secret" is
  // suppressed below. A named password or Basic credential is still a secret on a long line,
  // minified or not, so those detectors always run.
  const minified = line.length > 400 && !/\s{2,}/.test(line.slice(0, 40));

  if (line.includes('Basic')) for (const m of line.matchAll(BASIC_IN_TEXT)) {
    const cred = basicCredential(m[1]);
    if (!cred || KNOWN_FAKE.test(cred)) continue;
    const s = m.index + m[0].length - m[1].length;
    add('block', 'Basic auth password', s, s + m[1].length, m[1]);
  }
  // A KV finding needs a password/auth key word as well as the ":" or "=".
  if ((line.includes(':') || line.includes('=')) && /pass|pwd|basic|auth|token|secret|credential|key/i.test(line)) for (const m of line.matchAll(KV_RE)) {
    const key = m[1];
    const quoted = m[2] ?? m[3];
    const v = (quoted ?? m[4]).trim();
    const s = m.index + m[0].length - (quoted !== undefined ? quoted.length + 1 : m[4].length) + (quoted ?? m[4]).indexOf(v);
    if (BASIC_KEY.test(key)) {
      const b = v.replace(/^Basic\s+/i, '');
      const cred = basicCredential(b);
      if (cred && !KNOWN_FAKE.test(cred)) add('block', 'Basic auth password', s + v.length - b.length, s + v.length, b);
      continue;
    }
    const words = keyWords(key);
    const passwordNamed = words.some((w) => PASSWORD_WORDS.has(w)) && !words.some((w) => NOT_A_VALUE_WORDS.has(w) && w !== 'key');
    const namedSecret = !passwordNamed && secretNamed(words);
    if (!passwordNamed && !namedSecret) continue;
    // A bare PASS key is a test result ("PASS": "FAIL") more often than a key, except as a shell or .env assignment.
    if (words.length === 1 && words[0] === 'pass' && !(quoted === undefined && /^\s*(?:export\s+)?PASS\s*=/.test(line))) continue;
    if (/^(?:password|passwd|passphrase|pwd|pass|secret|token)$/i.test(v)) continue; // a label: password:"Password"
    if (key === 'PWD') continue; // the shell's working directory (Emscripten and shell env dumps), not a password
    if (namedSecret ? !secretValueShaped(v) : !passwordShaped(v)) continue;
    // A value in a known vendor format is named by its vendor rule below, not as a generic secret.
    if (namedSecret && detectSecrets(v, { vendor: true }).length) continue;
    if (isPasswordLabel(v)) continue;
    if (quoted === undefined) {
      // A bare value: a literal in config and in SHOUTING_CASE assignments (.env, shell), a name or a call in code.
      // For a secret-named key in code, a bare value is an expression (namedSecret = !passwordNamed), not a literal.
      const envStyle = /^[A-Z][A-Z0-9_]*$/.test(key) && /^\s*(?:export\s+)?$/.test(line.slice(0, m.index));
      if (namedSecret && !envStyle && !CONFIG_FILE.test(path)) continue;
      if (!envStyle && /^[!~]|[()&|<>]/.test(v)) continue; // an expression: passwordNamed = words.some(...)
      if (!envStyle && !passwordLooksReal(v, path)) continue;
    }
    const kind = !namedSecret ? 'Hardcoded password' : words.some((w) => API_NAME_WORDS.has(w)) ? 'Hardcoded API key or token' : 'Hardcoded password or secret';
    add('block', kind, s, s + v.length, v);
  }

  // Subresource-integrity hashes (sha512-<base64>, in package-lock.json, yarn.lock and <script integrity=...>) are
  // public digests, not secrets: no "Possible secret" inside one.
  // Exact digest lengths only (sha256: 43 + "=", sha384: 64, sha512: 86 + "=="). Anything else after sha512- is not one.
  // Twilio account SIDs (AC + 32 hex) are public identifiers that sit next to Twilio keys: not a possible secret either.
  const notSecret = [
    ...(line.includes('sha') ? line.matchAll(/\b(?:sha256-[A-Za-z0-9+/]{43}=|sha384-[A-Za-z0-9+/]{64}|sha512-[A-Za-z0-9+/]{86}==)(?![A-Za-z0-9+/=])/g) : []),
    ...(line.includes('AC') ? line.matchAll(/\bAC[0-9a-f]{32}\b/g) : []),
    // HTTP public-key pins (pin-sha256="<base64 of a SHA-256>"): a public hash, exact length only.
    ...(line.includes('-sha256') ? line.matchAll(/\bping?-sha256\s?[=:]\s?["']?[A-Za-z0-9+/]{43}=(?![A-Za-z0-9+/=])/g) : []),
  ].map((m) => [m.index, m.index + m[0].length]);
  // Only the detector groups whose necessary substring is present (see couldMatch).
  const only = {
    vendor: /AKIA|AIza|sk[-_]|gh[pousr]_|xox[baprs]-/.test(line),
    privateKey: line.includes('PRIVATE KEY'),
    connection: line.includes('://'),
    jwt: line.includes('eyJ'),
    pwContext: /password|pwd|passwd|secret/i.test(line),
    entropy: ENTROPY_RUN.test(line),
  };
  for (const f of detectSecrets(line, only)) {
    const value = line.slice(f.start, f.end);
    if (f.confidence !== 'high' && notSecret.some(([a, b]) => f.start < b && f.end > a)) continue;
    const label = ENGINE_SUBTYPE_LABELS[f.subtype] || f.subtype;
    if (f.subtype === 'password') {
      // f.start points at the value; the regex stops at whitespace, so a quoted
      // value whose closing quote is missing is prose ('Possible password ...').
      const bare = trimValue(value);
      const q = value[0];
      if (/["'`]/.test(q) && !value.slice(1).includes(q)) continue;
      if (/^(password|passwd|pwd|secret|pass)$/i.test(bare)) continue; // a label, not a value
      // The regex stops at whitespace, not at the closing quote: judge the quoted string itself.
      const inner = /["'`]/.test(q) ? value.slice(1, value.indexOf(q, 1)) : bare;
      if (/^(?:password|passwd|passphrase|pwd|pass|secret)$/i.test(inner) || isPasswordLabel(inner)) continue;
      if (/(?<![\w-])["']?PWD["']?\s*[:=]\s*$/.test(line.slice(Math.max(0, f.start - 12), f.start))) continue; // working directory
      // Next to "secret" (not "password"), a value made of words is a name or a message: ReactPropTypesSecret = '...'.
      if (!/pass|pwd/i.test(line.slice(Math.max(0, f.start - 30), f.start)) && wordLike(inner)) continue;
      if (passwordLooksReal(value, path)) add('block', label, f.start, f.end, trimValue(value));
      continue;
    }
    if (f.confidence === 'high') {
      add('block', label, f.start, f.end, value);
    } else if (!noisy && !minified && f.confidence === 'medium') {
      // Identifiers, words and paths are not secrets: need letters and digits mixed in.
      if (!/\d.*\d/.test(value) || !/[a-z]/.test(value) || !/[A-Z]/.test(value) || value.includes('/')) continue;
      // Generic high-entropy string: often a hash or ID in code. Report it,
      // but only block when it is assigned to something named like a secret.
      const before = line.slice(Math.max(0, f.start - 40), f.start);
      const named = /(secret|token|api[_-]?key|apikey|access[_-]?key|auth|credential|private)[A-Za-z0-9_]*["']?\s*[:=]\s*["'`]?$/i.test(before);
      // Under 40 characters a bare random string is far more often an id (database, request, CSS-in-JS hash) than a
      // key, so it needs a secret-like name next to it. 40 and over (most provider secrets, base64 keys) still counts
      // bare, so an unknown key format is still seen.
      if (!named && value.length < 40 && !NEAR_SECRET_WORD.test(before)) continue;
      add(named ? 'block' : 'warn', named ? 'Secret-looking value' : 'Random-looking string (possible secret)', f.start, f.end, value);
    }
  }

  return results.sort((a, b) => a.start - b.start);
}

// Parse `git show --unified=0` style output into added lines with file + line number.
export function addedLinesFromPatch(patch) {
  const out = [];
  let file = null;
  let lineNo = 0;
  for (const raw of patch.split('\n')) {
    if (raw.startsWith('+++ ')) {
      const p = raw.slice(4).trim();
      file = p === '/dev/null' ? null : p.replace(/^b\//, '');
      continue;
    }
    if (raw.startsWith('@@')) {
      const m = /\+(\d+)/.exec(raw);
      lineNo = m ? Number(m[1]) : 0;
      continue;
    }
    if (!file) continue;
    if (raw.startsWith('+')) {
      out.push({ file, line: lineNo, text: raw.slice(1) });
      lineNo++;
    }
  }
  return out;
}

// Minimal .pushguardignore support: one glob per line (* and **), # comments.
// A rule that skips every file turns the guard off for the whole repo. The file comes with the repo, so a cloned
// repo (or an agent) could do that silently: such rules are not applied, and the CLI says so.
const CATCH_ALL = /^\/?(\*\*?|\*\*\/\*|\.|\/)?\/?$/;
export function catchAllIgnoreRules(content) {
  return content.split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('#') && CATCH_ALL.test(l));
}

export function parseIgnore(content) {
  return content
    .split('\n')
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith('#') && !CATCH_ALL.test(l))
    .map((g) => g.replace(/\/+$/, ''))
    .map((g) => {
      const re = g
        .replace(/[.+^$()|[\]\\]/g, '\\$&')
        .replace(/\*\*\/?/g, '\u0000')
        .replace(/\*/g, '[^/]*')
        .replace(/\?/g, '[^/]')
        .replace(/\u0000/g, '.*');
      return new RegExp(g.includes('/') ? `^${re.replace(/^\//, '')}(/|$)` : `(^|/)${re}(/|$)`);
    });
}
