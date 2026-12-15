// Large-input stress for any text detector (see adapter.mjs).
// Sizes grow in steps (100 KB, 1 MB, 10 MB at most); each run is a worker with a wall-clock cap and a heap cap, and a
// kind stops growing at its first failure (time over the cap, out of memory). Synthetic text only.
//   node redteam/stress-size.mjs [--adapter path] [--cap-ms 60000] [--heap-mb 768] [--sizes 100000,1000000,10000000]
// Modes: whole  = the detector on the whole text at once;
//        chunked = the same detector through chunked-detect (overlapping pieces, findings merged).
import { Worker, isMainThread, parentPort, workerData } from 'node:worker_threads';
import { fileURLToPath } from 'node:url';
import { loadAdapter, arg } from './adapter.mjs';
import { detectInChunks } from '../chunked-detect/chunks.mjs';


function make(kind, n) {
  const rep = (s) => s.repeat(Math.ceil(n / s.length)).slice(0, n);
  switch (kind) {
    case 'prose': return rep('The committee reviewed the proposal and found it sound overall. ');
    case 'one long line (base64)': return rep('QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo'); // base64 of A-Z, not a key: push-guard:allow
    case 'detections (emails)': { let s = '', i = 0; while (s.length < n) s += `user${i}.x@corp${i++ % 97}.example.com, `; return s.slice(0, n); }
    case 'csv with PII': { let s = 'id,name,email,phone\n', i = 0; while (s.length < n) s += `${i},Maren Lindqvist,m${i}@example.com,+1 415 ${200 + (i % 700)} ${String(1000 + (i++ % 9000))}\n`; return s.slice(0, n); }
    case 'blob then name': return rep('QUJD').slice(0, n - 40) + ' please email Maren Vandermeer today';
    // Decode and rescan: many short base64 runs that decode to text, and runs nested two deep (the decode limit).
    case 'base64 of text, many runs': { const b = Buffer.from('an ordinary line of text, decoded and checked again').toString('base64'); return rep(b + ' '); }
    case 'base64 of base64': { const b = Buffer.from(Buffer.from('an ordinary line of text, nested two layers deep').toString('base64')).toString('base64'); return rep(b + '\n'); }
    case 'unicode mix': return rep('שלום Ｔｅｓｔ ٠١٢ á ​😀 ');
    default: throw new Error(kind);
  }
}

if (!isMainThread) {
  const { kind, n, mode, adapter } = workerData;
  const A = await loadAdapter(adapter);
  const text = make(kind, n);
  const m0 = process.memoryUsage().heapUsed;
  const t = performance.now();
  const findings = mode === 'whole' ? await A.detect(text) : await detectInChunks(text, A.detect, { yieldBetween: false });
  const scanMs = performance.now() - t;
  const t2 = performance.now();
  const out = A.redact(text, findings);
  parentPort.postMessage({ scanMs, sanitizeMs: performance.now() - t2, findings: findings.length, heapMb: (process.memoryUsage().heapUsed - m0) / 1e6, rssMb: process.memoryUsage().rss / 1e6, outLen: out.length });
} else {
  const A = await loadAdapter();
  console.log(`detector: ${A.name}`);
  const cap = Number(arg('--cap-ms', '60000')), heap = Number(arg('--heap-mb', '768'));
  const sizes = arg('--sizes', '100000,1000000,10000000').split(',').map(Number);
  const kinds = ['prose', 'one long line (base64)', 'detections (emails)', 'csv with PII', 'blob then name', 'base64 of text, many runs', 'base64 of base64', 'unicode mix'];
  console.log('| input | mode | size | scan ms | redact ms | findings | heap MB | result |\n|---|---|---|---|---|---|---|---|');
  for (const mode of ['whole', 'chunked']) for (const kind of kinds) for (const n of sizes) {
    const r = await new Promise((done) => {
      const w = new Worker(fileURLToPath(import.meta.url), { workerData: { kind, n, mode, adapter: A.path }, resourceLimits: { maxOldGenerationSizeMb: heap } });
      const timer = setTimeout(() => { w.terminate(); done({ status: `TIMEOUT > ${cap} ms` }); }, cap);
      w.on('message', (m) => { clearTimeout(timer); w.terminate(); done({ status: 'ok', ...m }); });
      w.on('error', (e) => { clearTimeout(timer); done({ status: 'ERROR ' + String(e.code || e.message).slice(0, 60) }); });
    });
    const size = n >= 1e6 ? `${n / 1e6} MB` : `${n / 1e3} KB`;
    console.log(`| ${kind} | ${mode} | ${size} | ${r.scanMs ? r.scanMs.toFixed(0) : '-'} | ${r.sanitizeMs ? r.sanitizeMs.toFixed(0) : '-'} | ${r.findings ?? '-'} | ${r.heapMb ? r.heapMb.toFixed(0) : '-'} | ${r.status} |`);
    if (r.status !== 'ok') break; // stop growing this kind at the first failure
  }
}
