#!/usr/bin/env node
// Synthesizes the soundtrack: a slow ambient score in D minor / F major at
// 96 BPM, bar-aligned to the scenes of timeline.js, plus soft key clicks and
// chimes for the terminal scenes. Pure synthesis: no samples, no dependencies.
//
//   node audio.mjs out/music.wav
import { writeFileSync, mkdirSync } from 'node:fs';
import path from 'node:path';

await import('./timeline.js');
const TL = globalThis.TL;
const out = process.argv[2] || 'out/music.wav';

const SR = 48000;
const DUR = TL.duration + 0.5;
const N = Math.ceil(SR * DUR);
const BEAT = 0.625, BAR = 4 * BEAT; // 96 BPM; every scene starts on a bar
const TAU = Math.PI * 2;
const hz = (m) => 440 * 2 ** ((m - 69) / 12);
const clamp = (x, a = 0, b = 1) => Math.min(b, Math.max(a, x));
const smooth = (x) => { x = clamp(x); return x * x * (3 - 2 * x); };

let seed = 0x2f6e2b1;
const rnd = () => { seed ^= seed << 13; seed >>>= 0; seed ^= seed >>> 17; seed ^= seed << 5; seed >>>= 0; return seed / 4294967296; };
const noise = () => rnd() * 2 - 1;

// buses: dry, reverb send, delay send
const mk = () => [new Float32Array(N), new Float32Array(N)];
const dry = mk(), rev = mk(), dly = mk();
const S = Object.fromEntries(TL.scenes.map((s) => [s.id, s.start]));
const sceneAt = (t) => { let id = TL.scenes[0].id; for (const s of TL.scenes) if (t >= s.start) id = s.id; return id; };

// ------------------------------------------------------------- harmony
const CH = {
  drone: { bass: 38, pad: [38, 45, 50, 57, 62, 69] },
  Dm: { bass: 38, pad: [53, 57, 60, 64] }, // Dm9
  Bb: { bass: 34, pad: [53, 57, 60, 62] }, // Bbmaj9
  F: { bass: 41, pad: [52, 57, 60, 67] }, // Fmaj9
  C: { bass: 36, pad: [52, 55, 57, 62] }, // C6/9
};
const bars = [
  'drone', 'drone', 'drone', 'drone', 'drone', 'drone', // 1  the problem
  'Dm', 'Dm', 'Bb', 'Bb', // 2  title
  'F', 'F', 'C', 'C', 'Dm', 'Dm', 'Bb', 'Bb', 'C', // 3  how it works
  'Dm', 'Dm', 'Bb', 'Bb', 'F', 'F', 'C', 'C', // 4  run it
  'Dm', 'Dm', 'Bb', 'Bb', 'F', 'F', 'C', 'C', 'C', // 5  approvals
  'Dm', 'Dm', 'Bb', 'Bb', 'F', 'F', 'C', 'C', // 6  generations
  'Dm', 'Dm', 'Bb', 'Bb', 'C', 'C', // 7  audit
  'F', 'F', 'Dm', 'Dm', 'Bb', 'C', // 8  gates
  'Dm', 'Dm', 'Bb', 'Bb', 'C', // 9  limits and roadmap
  'F', 'F', 'Bb', 'F', 'F', // 10 call to action
];
if (bars.length * BAR !== TL.duration) throw new Error(`bars cover ${bars.length * BAR}s, the film is ${TL.duration}s`);

// ---------------------------------------------------------------- voices
function pad(notes, t0, t1, gain, attack = 1.3, release = 1.8) {
  const a = Math.floor(t0 * SR), b = Math.min(N, Math.floor((t1 + release) * SR));
  notes.forEach((m, k) => {
    const f = hz(m), fl = f * 2 ** (6 / 1200), fr = f * 2 ** (-6 / 1200);
    const lfoP = k * 1.7 + t0;
    for (let i = a; i < b; i++) {
      const t = i / SR, lt = t - t0;
      const env = smooth(lt / attack) * (t > t1 ? 1 - smooth((t - t1) / release) : 1);
      const trem = 0.85 + 0.15 * Math.sin(TAU * 0.13 * t + lfoP);
      let l = 0, r = 0;
      for (let h = 1; h <= 8; h++) {
        const w = 1 / h ** 1.35;
        l += w * Math.sin(TAU * fl * h * t + k);
        r += w * Math.sin(TAU * fr * h * t + k * 2.1);
      }
      const g = gain * env * trem * 0.05;
      dry[0][i] += l * g; dry[1][i] += r * g;
      rev[0][i] += l * g * 0.45; rev[1][i] += r * g * 0.45;
    }
  });
}

function bass(m, t0, dur, gain) {
  const f = hz(m), a = Math.floor(t0 * SR), b = Math.min(N, Math.floor((t0 + dur + 0.12) * SR));
  for (let i = a; i < b; i++) {
    const lt = (i - a) / SR;
    const env = Math.min(1, lt / 0.012) * (0.72 + 0.28 * Math.exp(-lt / 0.25)) * (lt > dur ? Math.max(0, 1 - (lt - dur) / 0.12) : 1);
    const v = (0.5 * Math.sin(TAU * f * lt) + 0.42 * Math.sin(TAU * 2 * f * lt) + 0.22 * Math.sin(TAU * 3 * f * lt) + 0.1 * Math.sin(TAU * 4 * f * lt)) * env * gain;
    dry[0][i] += v; dry[1][i] += v;
  }
}

function pluck(m, t0, gain, pan = 0, decay = 0.24, toDelay = 0.55, toRev = 0.35) {
  const f = hz(m), a = Math.floor(t0 * SR), b = Math.min(N, a + Math.floor(decay * 6 * SR));
  const gl = gain * Math.cos((pan + 1) * Math.PI / 4), gr = gain * Math.sin((pan + 1) * Math.PI / 4);
  for (let i = a; i < b; i++) {
    const lt = (i - a) / SR;
    const env = Math.min(1, lt / 0.004) * Math.exp(-lt / decay);
    const v = (Math.sin(TAU * f * lt) + 0.55 * Math.exp(-lt / 0.16) * Math.sin(TAU * 2 * f * lt) + 0.34 * Math.exp(-lt / 0.11) * Math.sin(TAU * 3 * f * lt) + 0.2 * Math.exp(-lt / 0.07) * Math.sin(TAU * 4 * f * lt) + 0.12 * Math.exp(-lt / 0.05) * Math.sin(TAU * 6 * f * lt)) * env;
    dry[0][i] += v * gl; dry[1][i] += v * gr;
    dly[0][i] += v * gl * toDelay; dly[1][i] += v * gr * toDelay;
    rev[0][i] += v * gl * toRev; rev[1][i] += v * gr * toRev;
  }
}

function bell(m, t0, gain, decay = 0.5, pan = 0) {
  const f = hz(m), a = Math.floor(t0 * SR), b = Math.min(N, a + Math.floor(decay * 7 * SR));
  const gl = gain * Math.cos((pan + 1) * Math.PI / 4), gr = gain * Math.sin((pan + 1) * Math.PI / 4);
  for (let i = a; i < b; i++) {
    const lt = (i - a) / SR;
    const v = (Math.sin(TAU * f * lt) * Math.exp(-lt / decay) + 0.22 * Math.sin(TAU * f * 2.76 * lt) * Math.exp(-lt / (decay * 0.35)) + 0.1 * Math.sin(TAU * f * 5.4 * lt) * Math.exp(-lt / (decay * 0.18))) * Math.min(1, lt / 0.003);
    dry[0][i] += v * gl; dry[1][i] += v * gr;
    rev[0][i] += v * gl * 0.8; rev[1][i] += v * gr * 0.8;
  }
}

function kick(t0, gain) {
  const a = Math.floor(t0 * SR), b = Math.min(N, a + Math.floor(0.5 * SR));
  let ph = 0;
  for (let i = a; i < b; i++) {
    const lt = (i - a) / SR;
    ph += TAU * (44 + 78 * Math.exp(-lt / 0.032)) / SR;
    const v = (Math.sin(ph) * Math.exp(-lt / 0.17) + (lt < 0.003 ? noise() * 0.25 : 0)) * Math.min(1, lt / 0.0015) * gain;
    dry[0][i] += v; dry[1][i] += v;
  }
}

function rim(t0, gain) {
  const a = Math.floor(t0 * SR), b = Math.min(N, a + Math.floor(0.22 * SR));
  let lp = 0;
  for (let i = a; i < b; i++) {
    const lt = (i - a) / SR, n = noise();
    lp += 0.35 * (n - lp);
    const v = ((n - lp) * 0.55 * Math.exp(-lt / 0.035) + Math.sin(TAU * 196 * lt) * 0.5 * Math.exp(-lt / 0.05)) * gain;
    dry[0][i] += v * 0.9; dry[1][i] += v;
    rev[0][i] += v * 0.5; rev[1][i] += v * 0.5;
  }
}

function hat(t0, gain, pan) {
  const a = Math.floor(t0 * SR), b = Math.min(N, a + Math.floor(0.09 * SR));
  let lp = 0;
  for (let i = a; i < b; i++) {
    const lt = (i - a) / SR, n = noise();
    lp += 0.55 * (n - lp);
    const v = (n - lp) * Math.exp(-lt / 0.018) * gain;
    dry[0][i] += v * (1 - pan * 0.5); dry[1][i] += v * (1 + pan * 0.5);
  }
}

// filtered-noise swell: bell-shaped around `tc`, used at the cuts
function whoosh(tc, width, gain, colour = 0.08) {
  const a = Math.max(0, Math.floor((tc - width * 3) * SR)), b = Math.min(N, Math.floor((tc + width * 3) * SR));
  let l1 = 0, l2 = 0;
  for (let i = a; i < b; i++) {
    const t = i / SR, x = (t - tc) / width;
    const env = Math.exp(-x * x) * gain;
    const c = colour * (0.4 + 1.6 * smooth((t - (tc - width * 3)) / (width * 4)));
    l1 += c * (noise() - l1); l2 += c * (noise() - l2);
    dry[0][i] += l1 * env; dry[1][i] += l2 * env;
    rev[0][i] += l1 * env * 0.6; rev[1][i] += l2 * env * 0.6;
  }
}

function riser(t0, t1, gain) {
  const a = Math.floor(t0 * SR), b = Math.min(N, Math.floor(t1 * SR));
  let l1 = 0, l2 = 0, ph = 0;
  for (let i = a; i < b; i++) {
    const x = (i - a) / (b - a);
    const c = 0.03 + 0.4 * x * x;
    l1 += c * (noise() - l1); l2 += c * (noise() - l2);
    ph += TAU * (180 + 520 * x * x) / SR;
    const env = x * x * gain * (1 - smooth((x - 0.97) / 0.03));
    dry[0][i] += (l1 + Math.sin(ph) * 0.12) * env; dry[1][i] += (l2 + Math.sin(ph + 0.4) * 0.12) * env;
    rev[0][i] += l1 * env * 0.5; rev[1][i] += l2 * env * 0.5;
  }
}

function impact(t0, gain) {
  const a = Math.floor(t0 * SR), b = Math.min(N, a + Math.floor(4.5 * SR));
  let ph = 0, l1 = 0, l2 = 0;
  for (let i = a; i < b; i++) {
    const lt = (i - a) / SR;
    ph += TAU * (34 + 34 * Math.exp(-lt / 0.09)) / SR;
    const sub = Math.sin(ph) * Math.exp(-lt / 0.85) * Math.min(1, lt / 0.004) * 0.85;
    const c = 0.02 + 0.3 * Math.exp(-lt / 0.5);
    l1 += c * (noise() - l1); l2 += c * (noise() - l2);
    const wash = Math.exp(-lt / 1.1) * 0.55;
    dry[0][i] += (sub + l1 * wash) * gain; dry[1][i] += (sub + l2 * wash) * gain;
    rev[0][i] += l1 * wash * gain * 0.8; rev[1][i] += l2 * wash * gain * 0.8;
  }
}

function click(t0, gain, pan) {
  const a = Math.floor(t0 * SR), b = Math.min(N, a + Math.floor(0.018 * SR));
  const f = 1700 + rnd() * 900;
  for (let i = a; i < b; i++) {
    const lt = (i - a) / SR;
    const v = (noise() * Math.exp(-lt / 0.0016) * 0.7 + Math.sin(TAU * f * lt) * Math.exp(-lt / 0.004) * 0.5) * gain;
    dry[0][i] += v * (1 - pan); dry[1][i] += v * (1 + pan);
  }
}

// ------------------------------------------------------------ the score
// scene 1: a low pedal, sparse falling bells
pad(CH.drone.pad, 0.2, 14.6, 0.8, 3.5, 1.6);
for (const [t, m] of [[0.9, 81], [2.7, 77], [6.7, 74], [7.5, 72], [8.3, 70], [9.1, 69], [11.2, 76], [12.4, 74]]) bell(m, t, 0.13, 1.1, (m % 5 - 2) / 6);
for (const t of [6.7, 7.5, 8.3, 9.1]) kick(t, 0.16);
riser(12.6, 15, 0.16);

// pads: one voice per run of equal bars
for (let b = 6; b < bars.length;) {
  let e = b; while (e < bars.length && bars[e] === bars[b]) e++;
  const last = e === bars.length;
  pad(CH[bars[b]].pad, b * BAR, e * BAR - (last ? 0.4 : 0.15), b >= 61 ? 1.0 : 0.9, b === 6 || b === 61 ? 0.5 : 1.2, last ? 2.6 : 1.8);
  b = e;
}

// bass, drums, arpeggio
const ARP = [0, 1, 2, 3, 2, 1, 2, 3], ARP2 = [0, 2, 1, 3, 2, 3, 1, 2];
for (let b = 6; b < bars.length; b++) {
  const t0 = b * BAR, sc = sceneAt(t0 + 0.01), ch = CH[bars[b]];
  const demo = ['s4', 's5', 's6', 's7'].includes(sc);
  // bass
  if (sc === 's2' || sc === 's9' || sc === 's10') bass(ch.bass, t0, BAR * 0.92, 0.17);
  else { bass(ch.bass, t0, BEAT * 1.5, 0.19); bass(ch.bass, t0 + BEAT * 2.5, BEAT * 0.5, 0.14); bass(ch.bass + (b % 2 ? 7 : 0), t0 + BEAT * 3, BEAT * 0.9, 0.14); }
  // drums: scenes 3–8
  if (!['s2', 's9', 's10'].includes(sc)) {
    const kg = demo ? 0.22 : 0.27;
    kick(t0, kg); kick(t0 + BEAT * 2, kg * 0.9);
    if (b % 4 === 3) kick(t0 + BEAT * 3.5, kg * 0.6);
    rim(t0 + BEAT, demo ? 0.1 : 0.13); rim(t0 + BEAT * 3, demo ? 0.1 : 0.13);
    for (let s = 0; s < 8; s++) hat(t0 + s * BEAT / 2, (s % 2 ? 0.11 : 0.055) * (demo ? 0.8 : 1), s % 4 < 2 ? -0.4 : 0.4);
  }
  // arpeggio
  let ag = 0;
  if (sc === 's2') ag = b >= 8 ? 0.5 + 0.2 * (b - 8) : 0;
  else if (sc === 's3' || sc === 's8') ag = 1;
  else if (demo) ag = 0.62;
  else if (sc === 's9') ag = 0.5;
  else if (sc === 's10') ag = b >= 64 ? 0.55 : 0.9;
  if (ag > 0) {
    const pat = b % 4 === 3 ? ARP2 : ARP;
    for (let s = 0; s < 8; s++) {
      if (sc === 's9' && s % 2) continue; // half time in the breakdown
      if (b === bars.length - 1 && s > 3) continue; // let the last bar ring out
      const m = ch.pad[pat[s]] + 12;
      const acc = s % 4 === 0 ? 1 : s % 2 === 0 ? 0.8 : 0.62;
      pluck(m, t0 + s * BEAT / 2, 0.2 * ag * acc, s % 2 ? 0.45 : -0.45);
      if (ag >= 0.9 && s % 2 === 0) pluck(m + 12, t0 + s * BEAT / 2, sc === 's8' ? 0.09 : 0.06, s % 4 ? -0.6 : 0.6, 0.18);
    }
  }
}

// cuts: a soft swell under each scene change, impacts on the title and the close
for (const s of TL.scenes.slice(1)) whoosh(s.start - 0.05, 0.22, s.id === 's2' || s.id === 's10' ? 0.0 : 0.16);
impact(S.s2, 0.42);
riser(S.s10 - 2.3, S.s10, 0.14);
impact(S.s10, 0.38);
bell(81, S.s2 + 1.0, 0.07, 1.6); bell(88, S.s2 + 1.0, 0.04, 1.6, 0.3);
bell(84, S.s10 + 0.8, 0.07, 1.8); bell(79, S.s10 + 2.8, 0.05, 1.8, -0.3);

// terminal sounds: keys and chimes
let lastKey = -1;
for (const t of TL.keys) { if (t - lastKey < 0.034) continue; lastKey = t; click(t, 0.06 + rnd() * 0.025, (rnd() - 0.5) * 0.5); }
for (const c of TL.chimes) {
  if (c.kind === 'ok') { bell(81, c.t, 0.09, 0.4, -0.2); bell(88, c.t + 0.09, 0.08, 0.5, 0.2); }
  else if (c.kind === 'ask') { bell(74, c.t, 0.09, 0.45); bell(77, c.t + 0.13, 0.08, 0.5); }
  else if (c.kind === 'stop') { bell(76, c.t, 0.09, 0.5); bell(69, c.t + 0.15, 0.09, 0.7); kick(c.t, 0.22); }
}

// ----------------------------------------------------------- effects
// ping-pong delay, dotted eighth
{
  const d = Math.round(BEAT * 0.75 * SR), fb = 0.4;
  const bl = new Float32Array(N), br = new Float32Array(N);
  for (let i = 0; i < N; i++) {
    const inL = dly[0][i] + dly[1][i] * 0.3, inR = dly[1][i] + dly[0][i] * 0.3;
    const pl = i >= d ? bl[i - d] : 0, pr = i >= d ? br[i - d] : 0;
    bl[i] = inL + pr * fb; br[i] = inR + pl * fb;
    dry[0][i] += pl * 0.5; dry[1][i] += pr * 0.5;
    rev[0][i] += pl * 0.25; rev[1][i] += pr * 0.25;
  }
}
// reverb: damped combs into allpasses, a different set per side
function reverb(input, combs, aps) {
  const outp = new Float32Array(N);
  for (const len of combs) {
    const buf = new Float32Array(len); let p = 0, lp = 0;
    for (let i = 0; i < N; i++) {
      const y = buf[p]; lp += 0.32 * (y - lp);
      buf[p] = input[i] + lp * 0.86; p = p + 1 === len ? 0 : p + 1;
      outp[i] += y * 0.07;
    }
  }
  for (const len of aps) {
    const buf = new Float32Array(len); let p = 0;
    for (let i = 0; i < N; i++) {
      const b = buf[p], x = outp[i]; const y = -0.6 * x + b;
      buf[p] = x + 0.6 * y; p = p + 1 === len ? 0 : p + 1;
      outp[i] = y;
    }
  }
  return outp;
}
const wetL = reverb(rev[0], [2053, 2251, 2687, 3001, 3299, 3571], [401, 127, 71]);
const wetR = reverb(rev[1], [2111, 2311, 2633, 3067, 3343, 3613], [379, 139, 67]);

// -------------------------------------------------------------- master
let peak = 0;
for (let i = 0; i < N; i++) {
  const t = i / SR;
  const fade = smooth(t / 0.4) * (1 - smooth((t - (TL.duration - 2.4)) / 2.3));
  let l = (dry[0][i] + wetL[i] * 0.45) * fade, r = (dry[1][i] + wetR[i] * 0.45) * fade;
  l = Math.tanh(l * 1.4) / 1.4; r = Math.tanh(r * 1.4) / 1.4;
  dry[0][i] = l; dry[1][i] = r;
  peak = Math.max(peak, Math.abs(l), Math.abs(r));
}
const norm = 0.84 / peak;
const pcm = Buffer.alloc(44 + N * 4);
pcm.write('RIFF', 0); pcm.writeUInt32LE(36 + N * 4, 4); pcm.write('WAVEfmt ', 8);
pcm.writeUInt32LE(16, 16); pcm.writeUInt16LE(1, 20); pcm.writeUInt16LE(2, 22); pcm.writeUInt32LE(SR, 24);
pcm.writeUInt32LE(SR * 4, 28); pcm.writeUInt16LE(4, 32); pcm.writeUInt16LE(16, 34); pcm.write('data', 36); pcm.writeUInt32LE(N * 4, 40);
for (let i = 0; i < N; i++) {
  pcm.writeInt16LE(Math.round(clamp(dry[0][i] * norm, -1, 1) * 32767), 44 + i * 4);
  pcm.writeInt16LE(Math.round(clamp(dry[1][i] * norm, -1, 1) * 32767), 46 + i * 4);
}
mkdirSync(path.dirname(path.resolve(out)), { recursive: true });
writeFileSync(out, pcm);
console.log(`${out}: ${DUR.toFixed(1)}s, peak before normalizing ${peak.toFixed(2)}`);
