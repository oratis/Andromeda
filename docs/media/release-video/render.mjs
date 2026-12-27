#!/usr/bin/env node
// Renders index.html frame by frame with headless Chrome over the DevTools
// protocol. No npm dependencies: Node 22+ (global WebSocket and fetch).
//
//   node render.mjs --still 12.5 out/still.png        one frame as PNG
//   node render.mjs --stills 1,2.5,40 out/dir         several frames as PNG
//   node render.mjs --range 0 15 out/seg-00.mp4       frames [0, 15) as H.264
//   node render.mjs --eval 108 'document.title'       seek, then print an expression
//
// The page exposes `window.ready` (a promise) and `window.seek(seconds)`.
// Every frame is a function of its time alone, so when Chrome stops answering
// (its GPU process can die under memory pressure) the renderer starts a new
// Chrome and carries on from the frame it was on.
import { spawn } from 'node:child_process';
import { mkdirSync, writeFileSync, rmSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const argv = process.argv.slice(2);
const FPS = Number(process.env.FPS || 30);
const W = 1920, H = 1080;
const CHROME = process.env.CHROME || '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';
const FRAME_TIMEOUT = Number(process.env.FRAME_TIMEOUT || 45000);
const MAX_RESTARTS = 8;

const mode = argv[0];
if (!['--still', '--stills', '--range', '--eval'].includes(mode)) {
  console.error('usage: render.mjs --still <t> <out.png> | --stills <t,t,…> <dir> | --range <start> <end> <out.mp4>');
  process.exit(2);
}

const timeout = (promise, ms, what) => new Promise((resolve, reject) => {
  const timer = setTimeout(() => reject(new Error(`${what}: no answer in ${ms / 1000}s`)), ms);
  promise.then((v) => { clearTimeout(timer); resolve(v); }, (e) => { clearTimeout(timer); reject(e); });
});

let launches = 0;
let current = null; // the live session, so the exit handler can stop it

async function launch() {
  const profile = path.join(here, '.cache', `chrome-${process.pid}-${++launches}`);
  mkdirSync(profile, { recursive: true });
  const chrome = spawn(CHROME, [
    '--headless=new', `--user-data-dir=${profile}`, '--remote-debugging-port=0',
    `--window-size=${W},${H}`, '--hide-scrollbars', '--force-device-scale-factor=1',
    '--no-first-run', '--no-default-browser-check', '--mute-audio',
    '--disable-background-timer-throttling', '--disable-renderer-backgrounding',
    '--force-color-profile=srgb', 'about:blank',
  ], { stdio: ['ignore', 'ignore', 'pipe'] });
  const session = { chrome, profile, ws: null };
  session.close = () => {
    try { session.ws?.close(); } catch {}
    try { chrome.kill('SIGKILL'); } catch {}
    try { rmSync(profile, { recursive: true, force: true }); } catch {}
  };
  current = session;

  const port = await new Promise((resolve, reject) => {
    let buf = '';
    const timer = setTimeout(() => reject(new Error('Chrome did not report its DevTools port')), 90000);
    chrome.stderr.on('data', (d) => {
      buf += d;
      const m = buf.match(/DevTools listening on ws:\/\/127\.0\.0\.1:(\d+)\//);
      if (m) { clearTimeout(timer); resolve(Number(m[1])); }
    });
    chrome.on('exit', (code) => { clearTimeout(timer); reject(new Error(`Chrome exited early (${code})`)); });
  });

  const targets = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
  const page = targets.find((t) => t.type === 'page');
  const ws = new WebSocket(page.webSocketDebuggerUrl);
  session.ws = ws;
  await timeout(new Promise((resolve, reject) => { ws.onopen = resolve; ws.onerror = () => reject(new Error('DevTools socket failed')); }), 30000, 'DevTools socket');

  let nextId = 0;
  const pending = new Map();
  const waiters = new Map();
  ws.onmessage = (ev) => {
    const msg = JSON.parse(ev.data);
    if (msg.id !== undefined) {
      const p = pending.get(msg.id); pending.delete(msg.id);
      if (!p) return;
      if (msg.error) p.reject(new Error(`${p.method}: ${msg.error.message}`)); else p.resolve(msg.result);
    } else if (waiters.has(msg.method)) {
      waiters.get(msg.method)(msg.params); waiters.delete(msg.method);
    } else if (msg.method === 'Runtime.exceptionThrown') {
      console.error('page exception:', msg.params.exceptionDetails?.exception?.description || msg.params.exceptionDetails?.text);
    } else if (msg.method === 'Runtime.consoleAPICalled' && msg.params.type === 'error') {
      console.error('page console.error:', msg.params.args.map((a) => a.value ?? a.description).join(' '));
    }
  };
  ws.onclose = () => { for (const p of pending.values()) p.reject(new Error(`${p.method}: DevTools socket closed`)); pending.clear(); };

  const send = (method, params = {}) => new Promise((resolve, reject) => {
    const id = ++nextId; pending.set(id, { resolve, reject, method });
    try { ws.send(JSON.stringify({ id, method, params })); } catch (e) { pending.delete(id); reject(e); }
  });
  const once = (method) => new Promise((resolve) => waiters.set(method, resolve));
  const evaluate = async (expression) => {
    const r = await send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
    if (r.exceptionDetails) throw new Error(`${expression}: ${r.exceptionDetails.exception?.description || r.exceptionDetails.text}`);
    return r.result.value;
  };

  await timeout((async () => {
    await send('Page.enable');
    await send('Runtime.enable');
    await send('Emulation.setDeviceMetricsOverride', { width: W, height: H, deviceScaleFactor: 1, mobile: false });
    const loaded = once('Page.loadEventFired');
    await send('Page.navigate', { url: pathToFileURL(path.join(here, 'index.html')).href });
    await loaded;
    await evaluate('window.ready');
  })(), 120000, 'loading the page');

  // one frame: PNG bytes of the page at time t
  session.evaluate = evaluate;
  session.frame = async (t, fast = false) => {
    await evaluate(`seek(${t})`);
    const shot = await send('Page.captureScreenshot', fast ? { format: 'png', optimizeForSpeed: true } : { format: 'png' });
    return Buffer.from(shot.data, 'base64');
  };
  return session;
}

process.on('exit', () => current?.close());
process.on('SIGINT', () => process.exit(130));
process.on('SIGTERM', () => process.exit(143));

let session = await launch();
let restarts = 0;
async function frame(t, fast) {
  for (;;) {
    try {
      return await timeout(session.frame(t, fast), FRAME_TIMEOUT, `frame at ${t.toFixed(3)}s`);
    } catch (e) {
      if (++restarts > MAX_RESTARTS) throw e;
      console.error(`${e.message}; starting Chrome again (${restarts}/${MAX_RESTARTS})`);
      session.close();
      session = await launch();
    }
  }
}

if (mode === '--eval') {
  await session.evaluate(`seek(${Number(argv[1])})`);
  console.log(JSON.stringify(await session.evaluate(argv[2]), null, 1));
} else if (mode === '--stills') {
  const outDir = argv[2]; mkdirSync(outDir, { recursive: true });
  for (const t of argv[1].split(',').map(Number)) {
    writeFileSync(path.join(outDir, `t-${t.toFixed(2).padStart(7, '0')}.png`), await frame(t));
  }
  console.log(`stills -> ${outDir}`);
} else if (mode === '--still') {
  const t = Number(argv[1]); const out = argv[2];
  mkdirSync(path.dirname(path.resolve(out)), { recursive: true });
  writeFileSync(out, await frame(t));
  console.log(`still ${t}s -> ${out}`);
} else {
  const start = Number(argv[1]), end = Number(argv[2]); const out = argv[3];
  mkdirSync(path.dirname(path.resolve(out)), { recursive: true });
  const first = Math.round(start * FPS), last = Math.round(end * FPS);
  const ff = spawn('ffmpeg', [
    '-y', '-loglevel', 'error', '-f', 'image2pipe', '-framerate', String(FPS), '-c:v', 'png', '-i', '-',
    '-vf', 'scale=in_range=full:out_range=tv:out_color_matrix=bt709,format=yuv420p',
    '-c:v', 'libx264', '-preset', 'medium', '-crf', '15', '-g', String(FPS), '-bf', '2',
    '-colorspace', 'bt709', '-color_primaries', 'bt709', '-color_trc', 'bt709', '-color_range', 'tv',
    '-r', String(FPS), '-video_track_timescale', '15360', out,
  ], { stdio: ['pipe', 'inherit', 'inherit'] });
  const done = new Promise((resolve, reject) => ff.on('exit', (c) => (c === 0 ? resolve() : reject(new Error(`ffmpeg exited ${c}`)))));
  const t0 = Date.now();
  for (let f = first; f < last; f++) {
    const png = await frame(f / FPS, true);
    if (!ff.stdin.write(png)) await new Promise((r) => ff.stdin.once('drain', r));
    if ((f - first) % 150 === 149) console.log(`${out}: ${f - first + 1}/${last - first} frames, ${((Date.now() - t0) / (f - first + 1)).toFixed(0)} ms/frame`);
  }
  ff.stdin.end();
  await done;
  console.log(`${out}: ${last - first} frames in ${((Date.now() - t0) / 1000).toFixed(0)}s${restarts ? `, Chrome restarted ${restarts}x` : ''}`);
}
session.close();
process.exit(0);
