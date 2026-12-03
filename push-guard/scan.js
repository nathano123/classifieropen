// push-guard scanner: finds secrets in code that is about to leave the developer's machine.
//
// detectors/secrets.js finds vendor keys, private keys, JWTs, connection strings, passwords and high-entropy tokens;
// this file adds the patterns that matter in source code (more vendor key formats, AWS secret keys, Slack webhooks),
// sensitive file names (.env, *.pem, id_rsa ...) and the rules that keep false alarms down in code.
// Pure functions, no I/O, so it is easy to test.

import { detectSecrets } from './detectors/secrets.js';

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
  // Files and diffs are read line by line, so a key block is recognised by its first line.
  ['Private key', /-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----/g],
  ['AWS secret key', /\baws_secret_access_key\b["']?\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})\b/gi],
];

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

// Values next to "password =" that are code, not a literal secret.
const CODE_VALUE = /^(None|null|nil|undefined|true|false|""|''|os\.|process\.|env\.|getenv|System\.|config\.|settings\.|self\.|this\.|ENV\[|\$|\(|\[|\{|[A-Za-z_][A-Za-z0-9_]*\(|[A-Za-z_][A-Za-z0-9_.]*[,;)]?$)/;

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

function passwordLooksReal(rawValue, path) {
  const quoted = /^["'`]/.test(rawValue);
  const v = rawValue.replace(/^["'`]+|["'`,;)\]}]+$/g, '');
  if (v.length < 6) return false;
  if (KNOWN_FAKE.test(v)) return false;
  if (quoted) return true; // a string literal
  // Bare value: a literal in .env / yaml / ini (unless it references a variable),
  // but in code it is a variable name, env lookup or call.
  if (CONFIG_FILE.test(path)) return !/^[$%{]/.test(rawValue);
  return !CODE_VALUE.test(rawValue);
}

// Scan one line of added code. Returns [{severity, kind, value}].
//   severity "block": a secret -> ask before pushing
//   severity "warn":  possible secret -> reported only
export function scanLine(line, path = '') {
  if (!line || line.length > 5000) return [];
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

  for (const [kind, re] of EXTRA_KEY_PATTERNS) {
    for (const m of line.matchAll(re)) {
      const value = m[1] ?? m[0];
      const s = m.index + m[0].length - value.length;
      add('block', kind, s, s + value.length, value);
    }
  }

  const noisy = NOISY_FILE.test(path);
  // Minified / generated code: only trust the vendor-prefixed patterns.
  const minified = line.length > 400 && !/\s{2,}/.test(line.slice(0, 40));
  for (const f of detectSecrets(line)) {
    const value = line.slice(f.start, f.end);
    const label = ENGINE_SUBTYPE_LABELS[f.subtype] || f.subtype;
    if (f.subtype === 'password') {
      // f.start points at the value; the regex stops at whitespace, so a quoted
      // value whose closing quote is missing is prose ('Possible password ...').
      if (minified) continue;
      const bare = value.replace(/^["'`]+|["'`,;)\]}]+$/g, '');
      const q = value[0];
      if (/["'`]/.test(q) && !value.slice(1).includes(q)) continue;
      if (/^(password|passwd|pwd|secret|pass)$/i.test(bare)) continue; // a label, not a value
      if (passwordLooksReal(value, path)) add('block', label, f.start, f.end, value.replace(/^["'`]+|["'`,;)\]}]+$/g, ''));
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
