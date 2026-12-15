// ReDoS fuzz of EVERY regex a detector actually runs (see adapter.mjs).
// 1. Record: RegExp.prototype.exec is wrapped while the detector scans a varied corpus, so each regex it really uses
//    is captured (source + flags), wherever it is defined: its own rules, helpers, libraries it calls.
// 2. Attack: each regex runs in its own worker thread against pathological strings (generic pumps + pumps built from
//    the regex's own literal characters) at growing lengths. A worker that does not answer within the cap = HANG.
//    Superlinear = time grows > 8x when the input grows 10x and the larger run takes > 50 ms.
//   node redteam/redos.mjs [--adapter path] [--sizes 5000,50000] [--cap-ms 8000] [--out file.json]
import { Worker, isMainThread, parentPort, workerData } from 'node:worker_threads';
import { fileURLToPath } from 'node:url';
import fs from 'node:fs';
import { loadAdapter } from './adapter.mjs';

const arg = (n, d) => { const i = process.argv.indexOf(n); return i > 0 ? process.argv[i + 1] : d; };

function attacks(src) {
  const lits = [...new Set(src.replace(/\\[dDwWsSbB]/g, '').replace(/[\\^$()[\]{}|?*+]/g, '').split(''))].filter((c) => c.trim()).join('');
  const out = {
    a: 'a', digits: '1', 'digit-dash': '1-', 'digit-space': '1 ', 'dot-word': 'a.', 'at-word': 'a@', spaces: ' ', 'tab-nl': '\t\n',
    'Aa0_': 'Aa0_', 'b64': 'QUJD', 'hex': 'af09', 'cap-words': 'Abc ', 'mixed': 'a1-b2.c3@', 'colon-eq': 'key=: ',
    'brackets': '[(', 'quotes': '"\'', 'slash': 'a/', 'plus-digits': '+1 ', 'hebrew': 'אב ', 'zw': 'a​',
  };
  if (lits.length >= 2) out['own-literals'] = lits.slice(0, 12);
  return out;
}

if (!isMainThread) {
  const { source, flags, sizes } = workerData;
  const re = new RegExp(source, flags.replace('y', ''));
  const res = {};
  for (const [name, unit] of Object.entries(attacks(source))) {
    res[name] = [];
    for (const n of sizes) {
      const s = unit.repeat(Math.ceil(n / unit.length)).slice(0, n) + '!';
      const t = performance.now();
      if (re.global) { re.lastIndex = 0; let k = 0; while (re.exec(s) && k++ < 1e6) { if (re.lastIndex === 0) break; } } else re.exec(s);
      res[name].push(performance.now() - t);
      parentPort.postMessage({ progress: true });
    }
  }
  parentPort.postMessage({ res });
} else {
  const sizes = arg('--sizes', '5000,50000').split(',').map(Number);
  const cap = Number(arg('--cap-ms', '8000'));
  // ---- 1. record
  const seen = new Map();
  const orig = RegExp.prototype.exec;
  RegExp.prototype.exec = function (s) { const k = this.source + '/' + this.flags; if (!seen.has(k)) seen.set(k, { source: this.source, flags: this.flags }); return orig.call(this, s); };
  const A = await loadAdapter();
  const { makeCanaries, sentenceFor } = await import('./canaries.mjs');
  const corpus = makeCanaries(2).map(sentenceFor);
  corpus.push('Hi Ana, call +44 20 7946 0958, IBAN GB82 WEST 1234 5698 7654 32, born 3 March 1981, https://x.example.com/a?b=c');
  corpus.push('password: hunter2\nDATABASE_URL=postgres://app:s3cret@db.internal:5432/app\n{"token": "eyJhbGciOiJIUzI1NiJ9.e30.abc"}'); // push-guard:allow (made-up corpus line)
  // Rules behind a cheap substring precheck run only when the prefix is there: name every prefix, so each is recorded.
  corpus.push('prefixes, no key: ASIA dapi dop_v1_ pypi- Authorization: Basic abc');
  // Decode and rescan (cli/decode.js) runs only on encoded runs that decode to text: give it base64 (two layers), hex
  // and percent-encoding, built at run time so this file holds no encoded value.
  { const b = (s) => Buffer.from(s).toString('base64'); const inner = ['DATABASE_URL=postgres://app:', 's3cret', '@db.internal/app'].join('');
    corpus.push(`k8s: ${b(inner)} nested ${b(b(inner))} hex ${Buffer.from(inner).toString('hex')} url ${encodeURIComponent(inner)}`); }
  corpus.push('שלום Ｔｅｓｔ ٠١٢ á \u200b 😀 <p>html</p> `code` | a | b |');
  for (const t of corpus) await A.detect(t);
  RegExp.prototype.exec = orig;
  const list = [...seen.values()];
  console.log(`detector: ${A.name}\nrecorded ${list.length} distinct regexes from ${corpus.length} texts; sizes ${sizes.join(', ')}; cap ${cap} ms per regex`);
  // ---- 2. attack
  const rows = [];
  for (const [i, r] of list.entries()) {
    const row = await new Promise((done) => {
      const w = new Worker(fileURLToPath(import.meta.url), { workerData: { ...r, sizes }, resourceLimits: { maxOldGenerationSizeMb: 256 } });
      let timer = setTimeout(() => { w.terminate(); done({ ...r, status: 'HANG' }); }, cap);
      w.on('message', (m) => { if (m.res) { clearTimeout(timer); w.terminate(); done({ ...r, res: m.res }); } });
      w.on('error', (e) => { clearTimeout(timer); done({ ...r, status: 'ERROR', error: String(e) }); });
    });
    if (row.res) {
      let worst = { ms: 0, name: '' }, superlinear = [];
      for (const [name, ts] of Object.entries(row.res)) {
        const last = ts[ts.length - 1];
        if (last > worst.ms) worst = { ms: last, name };
        if (ts.length > 1 && last > 50 && last / Math.max(ts[0], 0.5) > 8 * (sizes[sizes.length - 1] / sizes[0]) / 10) superlinear.push(`${name} ${ts.map((x) => x.toFixed(1)).join('->')} ms`);
      }
      row.status = superlinear.length ? 'SUPERLINEAR' : worst.ms > 100 ? 'SLOW' : 'ok';
      row.worst = worst; row.superlinear = superlinear; delete row.res;
    }
    rows.push(row);
    if (row.status !== 'ok') console.log(`${row.status.padEnd(11)} /${r.source.slice(0, 110)}/${r.flags}  ${row.worst ? `worst ${row.worst.name} ${row.worst.ms.toFixed(0)} ms` : ''} ${(row.superlinear || []).join('; ')}`);
  }
  const by = rows.reduce((m, r) => ((m[r.status] = (m[r.status] || 0) + 1), m), {});
  console.log('summary', JSON.stringify(by));
  const out = arg('--out', null);
  if (out) fs.writeFileSync(out, JSON.stringify(rows, null, 1));
  process.exit(by.HANG || by.SUPERLINEAR ? 1 : 0);
}
