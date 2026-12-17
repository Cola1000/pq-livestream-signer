// Records the viewer overlay while each attack runs, for demo clips (YouTube videos).
//
// Edge runs headless; the page is recorded through the Chrome DevTools Protocol (Page.startScreencast),
// so only the page content is captured, not the desktop. JPEG frames are streamed straight into ffmpeg as
// 30 frame/s video by compositor timestamp (nothing is saved to disk). Attacks are chosen through the proxy
// panel on that same page (pick a mode, click Apply), so the panel in the video shows the active attack.
// Output: the full video, one clip per attack, and timeline.json with the overlay status during each attack.
//
//   node record-clips.mjs <msedge.exe> <temp-profile-folder> <output-folder> <signer-label> [mode,mode,...]
//
// Run by record-clips.ps1, which also starts the stream (run-live.ps1 -Experiment demo).
import { spawn, spawnSync } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const [edgePath, workDir, outDir, signer = 'pc', only = ''] = process.argv.slice(2);
if (!outDir) {
  console.error('usage: node record-clips.mjs <msedge.exe> <profile-folder> <output-folder> [signer]');
  process.exit(2);
}
const OVERLAY = 'http://127.0.0.1:8080/index.html';
const PORT = 9333;
const WIDTH = 1000;
const HEIGHT = 1320; // the video, badge, segment log and proxy panel fit on one screen
// [mode, seconds the attack is active, percent of requests that fail (loss mode only)]. For the demo, loss
// is set to 25% so glitches and gaps have time to show up within one clip (E3 uses 5%); the panel shows it.
const ALL_MODES = [
  ['drop', 16], ['insert-unsigned', 16], ['insert-foreign', 16], ['reorder', 18], ['replay', 16],
  ['strip-manifest', 16], ['downgrade', 16], ['resign', 16], ['substitute', 16], ['loss', 30, 25],
];
const MODES = only ? ALL_MODES.filter(([m]) => only.split(',').includes(m)) : ALL_MODES;
if (MODES.length === 0) throw new Error(`unknown mode: ${only}`);
const RECOVER = 10; // seconds after returning to 'none', so the recovery is recorded too
const LEAD = 3; // seconds before the attack that are included in the clip

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function run(cmd, args) {
  const r = spawnSync(cmd, args, { stdio: 'inherit' });
  if (r.status !== 0) throw new Error(`${cmd} failed (${r.status})`);
}

mkdirSync(workDir, { recursive: true });
mkdirSync(outDir, { recursive: true });
const edge = spawn(edgePath, [
  '--headless=new', '--disable-gpu', '--disable-extensions', '--no-first-run', '--mute-audio',
  '--autoplay-policy=no-user-gesture-required', `--window-size=${WIDTH},${HEIGHT}`,
  `--remote-debugging-port=${PORT}`, `--user-data-dir=${join(workDir, 'profile')}`, 'about:blank',
], { stdio: 'ignore' });

async function pageSocket() {
  for (let i = 0; i < 150; i++) {
    try {
      // DevTools endpoint of headless Edge on this same machine (127.0.0.1), not over the network.
      // nosemgrep: typescript.react.security.react-insecure-request.react-insecure-request
      const list = await (await fetch(`http://127.0.0.1:${PORT}/json/list`)).json();
      const page = list.find((t) => t.type === 'page');
      if (page) return page.webSocketDebuggerUrl;
    } catch {
      // Edge is not ready yet
    }
    await sleep(200);
  }
  throw new Error('Edge DevTools did not come up');
}

const ws = new WebSocket(await pageSocket());
await new Promise((resolve, reject) => { ws.onopen = resolve; ws.onerror = reject; });

let nextId = 1;
const pending = new Map();
const t0 = Date.now();
const now = () => (Date.now() - t0) / 1000;

// Full video, encoded while recording, at a constant FPS. The screencast only sends frames when
// the page changes; the video on the page runs at 30 frame/s, so frames arrive about every 33 ms.
// Arrival times here jitter (by up to tens of ms), but the compositor timestamps in the frame
// metadata are regular. Each frame is placed in a 1/FPS slot by that compositor timestamp:
// - If several frames land in the same slot, the newest one is used. DOM changes (log lines,
//   status) add compositor frames between two video frames (60 Hz vsync, 30 frame/s video); slot
//   boundaries are shifted by a quarter slot so those extra frames land in the previous video
//   frame's slot instead of taking the next video frame's slot.
// - Skipped slots are filled with the previous frame, because the page really did not change.
// One frame is held until the frame for the next slot arrives, and only then written to ffmpeg.
const FPS = 30;
const encode = ['-c:v', 'libx264', '-crf', '20', '-pix_fmt', 'yuv420p', '-movflags', '+faststart'];
const full = join(outDir, 'all-attacks.mp4');
const ffmpeg = spawn('ffmpeg', ['-hide_banner', '-loglevel', 'error', '-y',
  '-f', 'image2pipe', '-framerate', String(FPS), '-c:v', 'mjpeg', '-i', '-', '-vf', `scale=${WIDTH}:${HEIGHT}`,
  '-preset', 'veryfast', ...encode, full],
  { stdio: ['pipe', 'inherit', 'inherit'] });
const ffmpegDone = new Promise((resolve) => ffmpeg.on('close', resolve));
let frameCount = 0; // screencast frames received
let firstFrameAt = null; // seconds since t0; time 0 in the video
let firstStamp = null; // compositor timestamp (seconds) of the first frame
let lastSlot = -1; // last slot already written to ffmpeg
let held = null; // { slot, jpeg }: newest frame for a slot not yet written
let stopped = false;
// written: video frames; repeated: slots filled with the previous frame; single: a gap of exactly
// one slot (a missed video frame, not an idle page); merged: frames replaced by a newer frame in
// their slot
const slots = { written: 0, repeated: 0, single: 0, merged: 0 };

// Write the held frame to its slot, then repeat it up to just before `until`
function flush(until) {
  ffmpeg.stdin.write(held.jpeg);
  lastSlot = held.slot;
  slots.written += 1;
  if (until - lastSlot === 2) slots.single += 1;
  while (lastSlot < until - 1) {
    ffmpeg.stdin.write(held.jpeg);
    lastSlot += 1;
    slots.written += 1;
    slots.repeated += 1;
  }
}

function putFrame(jpeg, stamp) {
  if (firstStamp === null) {
    firstStamp = stamp;
    firstFrameAt = now();
  }
  const slot = Math.max(0, Math.floor((stamp - firstStamp) * FPS + 0.25));
  if (held && slot <= held.slot) {
    held.jpeg = jpeg;
    slots.merged += 1;
    return;
  }
  if (held) flush(slot);
  held = { slot, jpeg };
}

// On stop: write the last frame and repeat it up to second `seconds`, so the video is as long
// as the recording
function padTo(seconds) {
  if (held) flush(Math.max(held.slot + 1, Math.round((seconds - firstFrameAt) * FPS)));
}

function send(method, params = {}) {
  const id = nextId++;
  ws.send(JSON.stringify({ id, method, params }));
  return new Promise((resolve) => pending.set(id, resolve));
}

ws.onmessage = (ev) => {
  const msg = JSON.parse(ev.data);
  if (msg.id && pending.has(msg.id)) {
    pending.get(msg.id)(msg);
    pending.delete(msg.id);
  } else if (msg.method === 'Page.screencastFrame') {
    frameCount += 1;
    if (!stopped) putFrame(Buffer.from(msg.params.data, 'base64'), msg.params.metadata.timestamp);
    send('Page.screencastFrameAck', { sessionId: msg.params.sessionId });
  }
};

async function evaluate(expression) {
  const r = await send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true });
  return r.result?.result?.value;
}

const state = () => evaluate(`({
  badge: document.getElementById('badge-text').textContent,
  cls: document.getElementById('badge').className,
  alert: document.getElementById('alert').hidden ? null : document.getElementById('alert-text').textContent,
  counts: document.getElementById('counts').textContent,
  proxy: document.getElementById('proxy-status').textContent,
  rows: [...document.querySelectorAll('#log tr')].slice(0, 5).map((tr) => [...tr.cells].map((c) => c.textContent).join(' | ')),
})`);

// Like a viewer/tester on the page: close old warnings (only for a new attack), pick the mode, Apply
const apply = (mode, dismissAlert, lossPercent = 5) => evaluate(`(() => {
  if (${dismissAlert}) document.getElementById('alert').hidden = true;
  document.getElementById('mode').value = '${mode}';
  document.getElementById('in').value = '2';
  document.getElementById('loss').value = '${lossPercent}';
  document.getElementById('apply').click();
  return true;
})()`);

await send('Page.enable');
await send('Runtime.enable');
await send('Emulation.setDeviceMetricsOverride', { width: WIDTH, height: HEIGHT, deviceScaleFactor: 1, mobile: false });
await send('Page.navigate', { url: OVERLAY });
// The overlay page is cross-origin isolated, so it is loaded in a new renderer process; a screencast started
// before that does not carry over. Start after the page has finished loading.
for (let i = 0; ; i++) {
  if (i > 100) throw new Error('overlay did not load');
  if (await evaluate(`location.href.startsWith('${OVERLAY}') && document.readyState === 'complete'`)) break;
  await sleep(200);
}
// Every frame: the screencast only sends changed frames, so everyNthFrame 2 would cut 30 frame/s video
// down to 15 frame/s
await send('Page.startScreencast', { format: 'jpeg', quality: 85, maxWidth: WIDTH, maxHeight: HEIGHT, everyNthFrame: 1 });
await sleep(3000);
if (frameCount === 0) throw new Error('screencast sent no frames');

let verifiedAt = null;
for (let i = 0; verifiedAt === null; i++) {
  if (i > 240) throw new Error('overlay never showed a verified segment');
  const s = await state();
  if (s && s.cls.split(' ').includes('ok')) verifiedAt = now();
  else await sleep(500);
}
console.log(`${verifiedAt.toFixed(1)} s: stream verified`);
await sleep(10000);

const timeline = [];
for (const [mode, hold, lossPercent] of MODES) {
  const start = now();
  await apply(mode, true, lossPercent);
  console.log(`${start.toFixed(1)} s: ${mode}`);
  await sleep(hold * 1000);
  const during = await state();
  await apply('none', false);
  await sleep(RECOVER * 1000);
  const after = await state();
  timeline.push({ mode, start, end: now(), holdSeconds: hold, lossPercent: lossPercent ?? null, during, after });
  console.log(`  during attack: ${during.badge}${during.alert ? ` | peringatan: ${during.alert}` : ''}`);
  console.log(`  after returning to none: ${after.badge}`);
}
const stopAt = now();
stopped = true;
padTo(stopAt);
await send('Page.stopScreencast');
const recordedSeconds = stopAt - firstFrameAt;
ws.close();
edge.kill();
ffmpeg.stdin.end();
if ((await ffmpegDone) !== 0) throw new Error('ffmpeg failed to encode the recording');
console.log(`${frameCount} screencast frames in ${recordedSeconds.toFixed(0)} s ` +
  `(${(frameCount / recordedSeconds).toFixed(1)} frame/s); ${slots.written} video frames, ` +
  `${slots.repeated} slots repeated (${slots.single} one-slot gaps), ${slots.merged} frames merged`);

const first = firstFrameAt;
const cut = (name, from, to) => run('ffmpeg', ['-hide_banner', '-loglevel', 'error', '-y',
  '-ss', Math.max(0, from - first).toFixed(2), '-i', full, '-t', (to - from).toFixed(2), '-preset', 'medium', ...encode, join(outDir, name)]);
cut('00-normal.mp4', verifiedAt, timeline[0].start);
timeline.forEach((e) => {
  const n = ALL_MODES.findIndex(([m]) => m === e.mode) + 1; // clip number matches the full recording
  cut(`${String(n).padStart(2, '0')}-${e.mode}.mp4`, e.start - LEAD, e.end);
});

writeFileSync(join(outDir, 'timeline.json'), JSON.stringify({
  signer, overlay: OVERLAY, viewport: [WIDTH, HEIGHT], leadSeconds: LEAD, recoverSeconds: RECOVER,
  verifiedAt, firstFrameAt, fps: FPS, frames: frameCount, videoFrames: slots.written,
  repeatedSlots: slots.repeated, singleSlotGaps: slots.single, mergedFrames: slots.merged, timeline,
}, null, 1));
console.log(`clips in ${outDir}`);
