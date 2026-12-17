// E2 measurement: check time in the browser (WASM) for segments and sidecars from the running
// stream. Results are sent to /_results/e2-wasm-<label>-<time>.json (mitm-proxy --results).
//
// URL parameters: ?n=300&label=edge
import init, { Verifier, SignatureVerifier, hash_segment } from './pkg/verifier_wasm.js';

const params = new URLSearchParams(location.search);
const N = Number(params.get('n') || 300);
const label = (params.get('label') || 'browser').replace(/[^A-Za-z0-9_-]/g, '');
const out = document.getElementById('out');

const bytes = async (url) => {
  const r = await fetch(url, { cache: 'no-store' });
  if (!r.ok) throw new Error(`${url}: ${r.status}`);
  return new Uint8Array(await r.arrayBuffer());
};

function summary(xs) {
  const s = [...xs].sort((a, b) => a - b);
  const q = (p) => s[Math.max(1, Math.ceil(s.length * p / 100)) - 1];
  return { n: s.length, min: s[0], median: q(50), p95: q(95), max: s[s.length - 1] };
}

async function run() {
  await init();
  const pub = await bytes('/channel/signer.pub');
  // Segments and sidecars from the current stream playlist
  const text = await (await fetch('/live/stream.m3u8', { cache: 'no-store' })).text();
  const uris = text.split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));
  const items = [];
  for (const u of uris) items.push({ segment: await bytes(`/live/${u}`), sidecar: await bytes(`/live/${u}.sig`) });
  if (items.length === 0) throw new Error('empty playlist');

  const sig = new SignatureVerifier(pub);
  const signatures = [];
  const hashing = [];
  const check = [];
  for (let i = 0; i < 10; i++) sig.verify(items[0].sidecar); // warm-up
  for (let i = 0; i < N; i++) {
    const it = items[i % items.length];
    let t = performance.now();
    const ok = sig.verify(it.sidecar);
    signatures.push(performance.now() - t);
    if (!ok) throw new Error('invalid signature');

    t = performance.now();
    hash_segment(it.segment);
    hashing.push({ bytes: it.segment.length, ms: performance.now() - t });

    // Full check like the overlay: segment hash + both signatures + chain (a fresh checker each time,
    // so every result is Ok, not Stale)
    const v = new Verifier(pub, undefined);
    t = performance.now();
    const c = v.check(it.sidecar, it.segment, Date.now());
    check.push(performance.now() - t);
    if (!c.verified) throw new Error(`check failed: ${c.kind}`);
    v.free();
  }
  const result = {
    userAgent: navigator.userAgent,
    crossOriginIsolated,
    n: N,
    segments: items.map((it) => it.segment.length),
    signaturesMs: summary(signatures),
    hashMs: summary(hashing.map((h) => h.ms)),
    hashMiBps: summary(hashing.map((h) => h.bytes / 1048576 / (h.ms / 1000)).filter(Number.isFinite)),
    checkMs: summary(check),
    samples: { signatures, check, hashing },
  };
  out.textContent = JSON.stringify({ ...result, samples: undefined }, null, 2);
  const stamp = new Date().toISOString().replace(/[-:]/g, '').replace(/\.\d+Z$/, 'Z');
  await fetch(`/_results/e2-wasm-${label}-${stamp}.json`, { method: 'POST', body: JSON.stringify(result) });
  document.title = 'done';
}

run().catch((e) => { out.textContent = `error: ${e.message ?? e}`; document.title = 'error'; });
