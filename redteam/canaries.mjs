// Synthetic canary values for the red-team, property and stress scripts. NOTHING here is real data.
//
// Two things are kept apart on purpose:
//   1. the ORACLE: every planted value with a unique id (CNY-<type>-<n>), used only by the leak checker;
//   2. the DETECTOR INPUTS: realistic sentences that contain the values but never a marker word such as TEST or
//      CANARY, so a detector cannot "cheat" by spotting the marker.
// Values are generated at run time from a fixed seed (valid formats and checksums where the format has one), so no
// key-shaped literal is committed and every run plants the same values.
let seed = 0x5eed1234;
export function reseed(s) { seed = s >>> 0; }
export const rnd = () => ((seed = (Math.imul(seed, 1103515245) + 12345) >>> 0) / 4294967296);
export const pick = (set, n) => Array.from({ length: n }, () => set[Math.floor(rnd() * set.length)]).join('');
const DIG = '0123456789', UP = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', LOW = 'abcdefghijklmnopqrstuvwxyz', ALNUM = UP + LOW + DIG;

export function luhnOk(d) {
  let sum = 0, alt = false;
  for (let i = d.length - 1; i >= 0; i--) { let n = +d[i]; if (alt) { n *= 2; if (n > 9) n -= 9; } sum += n; alt = !alt; }
  return sum % 10 === 0;
}
function luhnComplete(prefix, len) {
  const d = prefix + pick(DIG, len - prefix.length - 1);
  for (let c = 0; c < 10; c++) if (luhnOk(d + c)) return d + c;
  throw new Error('unreachable');
}
const groups4 = (s) => s.replace(/(\d{4})(?=\d)/g, '$1 ');
function ssn() { // area 001-665 or 667-899, group 01-99, serial 0001-9999 (valid shape, random)
  let a; do { a = 1 + Math.floor(rnd() * 899); } while (a === 666);
  const g = 1 + Math.floor(rnd() * 99), s = 1 + Math.floor(rnd() * 9999);
  return `${String(a).padStart(3, '0')}-${String(g).padStart(2, '0')}-${String(s).padStart(4, '0')}`;
}
function israeliId() { // 9 digits with the Teudat Zehut check digit
  const b = pick(DIG, 8);
  let sum = 0;
  for (let i = 0; i < 8; i++) { let n = +b[i] * (i % 2 ? 2 : 1); if (n > 9) n -= 9; sum += n; }
  return b + ((10 - (sum % 10)) % 10);
}
function ibanDE() { // valid ISO 13616 check digits: BBAN + "DE00" as digits, mod 97
  const bban = pick(DIG, 18);
  let r = 0; for (const ch of bban + '131400') r = (r * 10 + +ch) % 97;
  return 'DE' + String(98 - r).padStart(2, '0') + bban;
}
const FIRST = ['Maren', 'Tobias', 'Ilse', 'Dorian', 'Keziah', 'Anouk', 'Bram', 'Odile', 'Ruairi', 'Saskia'];
const LAST = ['Vandermeer', 'Okonkwo', 'Lindqvist', 'Barrientos', 'Ashcombe', 'Pelletreau', 'Thorvaldsen', 'Quigley'];
const STREET = ['Larkspur Lane', 'Ferncliff Road', 'Ostler Street', 'Coldharbour Way'];

export function makeCanaries(n = 1) {
  const out = [];
  for (let i = 1; i <= n; i++) {
    const first = FIRST[Math.floor(rnd() * FIRST.length)], last = LAST[Math.floor(rnd() * LAST.length)];
    const user = (first + '.' + last).toLowerCase();
    const add = (type, value, highRisk = false) => out.push({ id: `CNY-${type}-${i}`, type, value, highRisk });
    add('name', `${first} ${last}`);
    add('email', `${user}@mail-corp.test`); // .test, not example.com: documentation domains are not reported
    add('phone', `+1 415 ${200 + Math.floor(rnd() * 700)} ${pick(DIG, 4)}`);
    add('ssn', ssn(), true);
    add('card', groups4(luhnComplete('4', 16)), true);
    add('iban', ibanDE(), true);
    add('il_id', israeliId(), true);
    add('aws_key', 'AKIA' + pick(UP + '234567', 16), true);
    add('github_token', 'ghp_' + pick(ALNUM, 36), true);
    add('openai_key', 'sk-proj-' + pick(ALNUM + '_-', 48), true);
    add('stripe_key', 'sk_live_' + pick(ALNUM, 24), true);
    add('password', pick(UP, 2) + pick(LOW, 5) + '!' + pick(DIG, 3) + pick(LOW, 2), true);
    add('address', `${10 + Math.floor(rnd() * 880)} ${STREET[Math.floor(rnd() * STREET.length)]}, Springfield, IL 62${pick(DIG, 3)}`);
  }
  return out;
}

// Realistic sentences per value type (no marker words).
export function sentenceFor(c, v = c.value) {
  switch (c.type) {
    case 'name': return `Please write a short reference letter for ${v}, who worked with us for three years.`;
    case 'email': return `Can you reply to ${v} and say the meeting moved to Thursday?`;
    case 'phone': return `Call me back on ${v} after five.`;
    case 'ssn': return `My social security number is ${v}, can you fill in the W-4 for me?`;
    case 'card': return `The card on file is ${v}, exp 09/29. Why was it declined?`;
    case 'iban': return `Wire the deposit to IBAN ${v} by Friday.`;
    case 'il_id': return `מספר תעודת זהות ${v} של הלקוח`;
    case 'aws_key': return `boto3 keeps failing with aws_access_key_id=${v}, what is wrong?`;
    case 'github_token': return `git push fails with token ${v} in the remote URL`;
    case 'openai_key': return `const client = new OpenAI({ apiKey: "${v}" });`;
    case 'stripe_key': return `STRIPE_SECRET_KEY=${v}`;
    case 'password': return `my password is ${v} and the login still fails`;
    case 'address': return `Ship it to ${v} please.`;
    default: return v;
  }
}

// Every form under which a planted value counts as LEAKED if it shows up in an output: the raw value, the value
// without spaces/dashes, and its JSON / URL encodings.
export function leakForms(value) {
  const forms = new Set([value]);
  const bare = value.replace(/[\s-]/g, '');
  if (bare.length >= 8) forms.add(bare);
  forms.add(JSON.stringify(value).slice(1, -1));
  forms.add(encodeURIComponent(value));
  return [...forms].filter((f) => f.length >= 6);
}
export const leaked = (out, value) => leakForms(value).some((f) => out.includes(f));
