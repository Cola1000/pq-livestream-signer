// Viewer overlay: plays the HLS stream with hls.js, then checks every segment with
// verifier-wasm (the same protocol::ChainVerifier as the E3 harness) against the public key
// pinned from the channel page.
//
// Optional URL parameters:
//   ?report=N&label=x  after N segments, send the check log to /_results (E2 measurement)
import init, { Verifier, fingerprint } from './pkg/verifier_wasm.js';

const MAX_AGE_MS = 30000; // manifest age limit by the viewer's clock
const LOG_ROWS = 15;

const $ = (id) => document.getElementById(id);
const params = new URLSearchParams(location.search);
const reportAfter = Number(params.get('report') || 0);
const label = (params.get('label') || 'live').replace(/[^A-Za-z0-9_-]/g, '');

// In report mode (headless measurement), status is also written to the console for diagnosis
const debug = (...args) => { if (reportAfter > 0) console.log('[overlay]', ...args); };

const state = {
  verifier: null,
  processed: new Set(), // segment numbers (hls.js sn) already checked
  pendingErrors: new Map(),
  queue: Promise.resolve(),
  lastVerifiedAt: 0,
  targetDuration: 2,
  counts: { ok: 0, glitch: 0, gap: 0, tamper: 0 },
  timings: [],
  report: [],
  reported: false,
};

function setBadge(cls, text) {
  $('badge').className = `badge ${cls}`;
  $('badge-text').textContent = text;
}

function showAlert(text) {
  $('alert-text').textContent = text;
  $('alert').hidden = false;
}
$('alert-close').onclick = () => { $('alert').hidden = true; };

function median(xs) {
  const s = [...xs].sort((a, b) => a - b);
  const n = s.length;
  return n === 0 ? NaN : n % 2 ? s[(n - 1) / 2] : (s[n / 2 - 1] + s[n / 2]) / 2;
}

// Display classes, same as mitm_proxy::viewer::Class
function classify(sidecarStatus, check, segmentMissing) {
  if (sidecarStatus === 404) return { cls: 'tamper', text: 'unsigned segment', detail: 'no signature for this segment' };
  if (sidecarStatus !== 200) return { cls: 'gap', text: 'manifest missing', detail: `signature could not be loaded (${sidecarStatus})` };
  switch (check.kind) {
    case 'ok':
      return segmentMissing
        ? { cls: 'glitch', text: 'glitch', detail: 'manifest verified, segment failed to load' }
        : { cls: 'ok', text: 'verified', detail: '' };
    case 'gap':
      return { cls: 'gap', text: `gap: ${check.missing} missing`, detail: 'segments dropped or lost before this one' + (segmentMissing ? '; segment failed to load' : '') };
    case 'malformed':
      return { cls: 'tamper', text: 'malformed signature', detail: check.detail };
    default:
      return { cls: 'tamper', text: check.kind.replace(/-/g, ' '), detail: check.detail };
  }
}

function addRow(sn, seq, verdict, ms) {
  const tr = document.createElement('tr');
  const cells = [sn, seq >= 0 ? seq : '–', verdict.text, verdict.detail, ms === null ? '–' : `${ms.toFixed(2)} ms`];
  cells.forEach((c, i) => {
    const td = document.createElement('td');
    td.textContent = c;
    if (i === 2) td.className = verdict.cls;
    tr.appendChild(td);
  });
  const log = $('log');
  log.prepend(tr);
  while (log.rows.length > LOG_ROWS) log.deleteRow(-1);
}

async function fetchSidecar(url) {
  try {
    const r = await fetch(`${url}.sig`, { cache: 'no-store' });
    if (!r.ok) return { status: r.status, bytes: null };
    return { status: 200, bytes: new Uint8Array(await r.arrayBuffer()) };
  } catch (e) {
    return { status: 0, bytes: null };
  }
}

// Checked one at a time in order of arrival, because the chain checker keeps state.
function enqueue(sn, url, segment) {
  if (state.processed.has(sn)) return; // hls.js sometimes reloads the same segment
  state.processed.add(sn);
  state.queue = state.queue.then(() => process(sn, url, segment)).catch((e) => console.error(e));
}

async function process(sn, url, segment) {
  const sidecar = await fetchSidecar(url);
  let check = null;
  let ms = null;
  if (sidecar.bytes) {
    const t0 = performance.now();
    check = state.verifier.check(sidecar.bytes, segment ?? undefined, Date.now());
    ms = performance.now() - t0;
    state.timings.push(ms);
  }
  const verdict = classify(sidecar.status, check, segment === null);
  const seq = check ? check.seq : -1;
  state.counts[verdict.cls] += 1;
  debug(`segment ${sn}: ${verdict.cls} ${verdict.text}`, ms === null ? '' : `${ms.toFixed(2)} ms`);
  if (verdict.cls === 'ok') state.lastVerifiedAt = Date.now();
  if (verdict.cls === 'tamper') showAlert(`segment ${sn}: ${verdict.text}${verdict.detail ? ` (${verdict.detail})` : ''}`);

  const badge = {
    ok: `Verified · seq ${seq}`,
    glitch: `Glitch · seq ${seq}`,
    gap: verdict.text.startsWith('gap') ? `Gap · ${check.missing} segment(s) missing` : 'Manifest missing',
    tamper: `NOT VERIFIED · ${verdict.text}`,
  }[verdict.cls];
  setBadge(verdict.cls, badge);
  addRow(sn, seq, verdict, ms);
  $('last').textContent = `#${sn}, seq ${seq >= 0 ? seq : '–'}, ${verdict.text}`;
  const t = state.timings.slice(-50);
  $('timing').textContent = t.length ? `median ${median(t).toFixed(2)} ms over the last ${t.length} segments` : '–';
  $('counts').textContent = Object.entries(state.counts).map(([k, v]) => `${k} ${v}`).join(' · ');

  state.report.push({ sn, seq, kind: check ? check.kind : `http-${sidecar.status}`, cls: verdict.cls, verifyMs: ms, segmentBytes: segment ? segment.length : null, at: Date.now() });
  if (reportAfter > 0 && !state.reported && state.report.length >= reportAfter) {
    state.reported = true;
    const body = JSON.stringify({ userAgent: navigator.userAgent, crossOriginIsolated, segments: state.report }, null, 1);
    const stamp = new Date().toISOString().replace(/[-:]/g, '').replace(/\.\d+Z$/, 'Z');
    await fetch(`/_results/e2-overlay-${label}-${stamp}.json`, { method: 'POST', body });
  }
}

// No new signed segments: a cut-off live edge looks the same as a stalled stream.
setInterval(() => {
  if (!state.lastVerifiedAt) return;
  const idle = (Date.now() - state.lastVerifiedAt) / 1000;
  if (idle > Math.max(3 * state.targetDuration, 6)) setBadge('waiting', `No new signed segment for ${idle.toFixed(0)} s`);
}, 1000);

async function start() {
  await init();
  const pub = new Uint8Array(await (await fetch('/channel/signer.pub', { cache: 'no-store' })).arrayBuffer());
  $('fingerprint').textContent = fingerprint(pub);
  state.verifier = new Verifier(pub, MAX_AGE_MS);

  const video = $('video');
  debug('Hls.isSupported', Hls.isSupported(), 'H.264 in MSE', self.MediaSource && MediaSource.isTypeSupported('video/mp4; codecs="avc1.64001f,mp4a.40.2"'));
  if (!Hls.isSupported()) {
    setBadge('tamper', 'hls.js is not supported in this browser');
    return;
  }
  // The segment content is copied in the fragment loader, before hls.js sees it: by FRAG_LOADED its buffer
  // has already been transferred to the transmuxer worker (detached), so it can no longer be read.
  const copies = new Map(); // sn -> copy of the segment content
  const BaseLoader = Hls.DefaultConfig.loader;
  class CopyingLoader extends BaseLoader {
    load(context, config, callbacks) {
      const onSuccess = callbacks.onSuccess;
      callbacks.onSuccess = (response, stats, ctx, details) => {
        if (ctx.frag && response.data instanceof ArrayBuffer) {
          copies.set(ctx.frag.sn, new Uint8Array(response.data.slice(0)));
          // Segments that are loaded but discarded by hls.js never reach FRAG_LOADED
          for (const sn of copies.keys()) if (sn < ctx.frag.sn - 10) copies.delete(sn);
        }
        onSuccess(response, stats, ctx, details);
      };
      super.load(context, config, callbacks);
    }
  }
  const hls = new Hls({ liveSyncDurationCount: 3, fLoader: CopyingLoader });
  hls.on(Hls.Events.LEVEL_LOADED, (_, data) => { state.targetDuration = data.details.targetduration; });
  hls.on(Hls.Events.FRAG_LOADED, (_, data) => {
    const sn = data.frag.sn;
    const segment = copies.get(sn) ?? null;
    copies.delete(sn);
    state.pendingErrors.delete(sn);
    enqueue(sn, data.frag.url, segment);
  });
  hls.on(Hls.Events.ERROR, (_, data) => {
    debug('hls.js error', data.type, data.details, data.fatal ? 'fatal' : '', data.error ? String(data.error) : '', data.event ?? '');
    const frag = data.frag;
    if (!frag || !String(data.details).startsWith('frag') || state.processed.has(frag.sn)) return;
    // hls.js retries on its own; if the segment still does not load, check only its manifest (glitch)
    clearTimeout(state.pendingErrors.get(frag.sn));
    state.pendingErrors.set(frag.sn, setTimeout(() => {
      state.pendingErrors.delete(frag.sn);
      enqueue(frag.sn, frag.url, null);
    }, 3000));
  });
  hls.loadSource('/live/stream.m3u8');
  hls.attachMedia(video);
}

// Attacker proxy panel (test tool)
async function refreshProxyStatus() {
  try {
    const s = await (await fetch('/_status', { cache: 'no-store' })).json();
    let text = `active: ${s.mode}`;
    if (s.mode === 'loss') text += ` (${Math.round(s.loss * 100)}% of requests fail)`;
    else if (s.at !== null && s.mode !== 'none') text += ` at segment ${s.at}`;
    $('proxy-status').textContent = text;
  } catch {
    $('proxy-status').textContent = '';
  }
}
$('apply').onclick = async () => {
  const loss = Math.min(100, Math.max(0, Number($('loss').value) || 0)) / 100;
  await fetch(`/_control?mode=${encodeURIComponent($('mode').value)}&in=${Number($('in').value) || 2}&loss=${loss}`);
  refreshProxyStatus();
};
setInterval(refreshProxyStatus, 2000);

start().catch((e) => setBadge('tamper', `overlay error: ${e.message ?? e}`));
