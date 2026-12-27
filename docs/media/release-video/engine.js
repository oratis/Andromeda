// Deterministic playback: every pixel is a function of `seek(t)`.
// CSS animations stay paused and are positioned through the Web Animations
// API; the sky, the terminals and the subtitles are drawn from `t` directly.
(() => {
  const TL = window.TL;
  const W = 1920, H = 1080;
  const clamp = (x, a = 0, b = 1) => Math.min(b, Math.max(a, x));
  const smooth = (x) => { x = clamp(x); return x * x * (3 - 2 * x); };
  const lerp = (a, b, k) => a + (b - a) * k;
  const esc = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  function rng(seed) {
    let s = seed >>> 0;
    return () => {
      s = (s + 0x6d2b79f5) >>> 0;
      let t = Math.imul(s ^ (s >>> 15), 1 | s);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }

  // ---------------------------------------------------------------- sky
  const sky = document.getElementById('sky');
  const g = sky.getContext('2d');
  const R = rng(20261226);
  const stars = Array.from({ length: 560 }, () => {
    const k = R();
    return {
      x: R() * W, y: R() * H, r: 0.5 + Math.pow(R(), 3.2) * 1.9, p: R() * 6.283, f: 0.35 + R() * 1.5,
      c: k < 0.14 ? '255,214,170' : k < 0.34 ? '176,196,255' : '255,255,255', a: 0.25 + R() * 0.75,
    };
  });
  const gauss = () => R() + R() + R() - 1.5;
  const P = [];
  for (let i = 0; i < 6400; i++) {
    const arm = i % 2;
    const r = 0.06 + Math.pow(R(), 0.7) * 0.94;
    const th = arm * Math.PI + r * 5.6 + gauss() * (0.1 + 0.36 * r);
    const k = R();
    let c;
    if (k < 0.05) c = '255,128,176';
    else if (r < 0.3) c = '255,226,188';
    else if (r < 0.6) c = k < 0.5 ? '200,208,255' : '236,224,255';
    else c = k < 0.6 ? '150,160,255' : '120,200,255';
    P.push({ r: r + gauss() * 0.02, th, s: 0.7 + R() * 1.6, b: (1 - r * 0.72) * (0.3 + R() * 0.7), c });
  }
  for (let i = 0; i < 1500; i++) {
    P.push({ r: Math.pow(R(), 1.9) * 0.27, th: R() * 6.283, s: 0.7 + R() * 1.5, b: 0.45 + R() * 0.5, c: '255,232,200' });
  }
  const noise = document.createElement('canvas');
  noise.width = noise.height = 256;
  {
    const n = noise.getContext('2d'); const img = n.createImageData(256, 256);
    for (let i = 0; i < img.data.length; i += 4) { const v = Math.floor(R() * 255); img.data[i] = img.data[i + 1] = img.data[i + 2] = v; img.data[i + 3] = 14; }
    n.putImageData(img, 0, 0);
  }
  const noisePattern = g.createPattern(noise, 'repeat');

  function camAt(t) {
    const sc = TL.scenes;
    let i = sc.findIndex((s) => t < s.start + s.dur);
    if (i < 0) i = sc.length - 1;
    const cur = sc[i].cam, prev = i > 0 ? sc[i - 1].cam : cur;
    const k = smooth((t - sc[i].start + 0.5) / 2.2);
    return { x: lerp(prev.x, cur.x, k), y: lerp(prev.y, cur.y, k), s: lerp(prev.s, cur.s, k), a: lerp(prev.a, cur.a, k) };
  }

  function drawSky(t) {
    g.globalCompositeOperation = 'source-over'; g.globalAlpha = 1;
    const bg = g.createLinearGradient(0, 0, W, H);
    bg.addColorStop(0, '#04050e'); bg.addColorStop(0.55, '#070920'); bg.addColorStop(1, '#05040f');
    g.fillStyle = bg; g.fillRect(0, 0, W, H);

    for (const s of stars) {
      const x = ((s.x - t * s.r * 1.4) % W + W) % W;
      g.globalAlpha = s.a * (0.62 + 0.38 * Math.sin(t * s.f + s.p));
      g.fillStyle = `rgb(${s.c})`;
      g.beginPath(); g.arc(x, s.y, s.r, 0, 6.283); g.fill();
    }

    const cam = camAt(t);
    const tilt = 0.4, phi = -0.44;
    g.save();
    g.globalCompositeOperation = 'lighter';
    g.translate(cam.x + Math.sin(t * 0.07) * 8, cam.y + Math.cos(t * 0.05) * 5);
    g.rotate(phi); g.scale(1, tilt);
    g.globalAlpha = 1;
    const haze = g.createRadialGradient(0, 0, 0, 0, 0, cam.s * 1.2);
    haze.addColorStop(0, `rgba(255,236,208,${0.62 * cam.a})`);
    haze.addColorStop(0.1, `rgba(255,212,170,${0.26 * cam.a})`);
    haze.addColorStop(0.42, `rgba(124,120,255,${0.085 * cam.a})`);
    haze.addColorStop(1, 'rgba(60,60,160,0)');
    g.fillStyle = haze; g.beginPath(); g.arc(0, 0, cam.s * 1.2, 0, 6.283); g.fill();
    const rot = t * 0.03;
    const k = cam.s / 520;
    for (const p of P) {
      const a = p.th + rot;
      g.globalAlpha = Math.min(1, p.b * cam.a * 0.62);
      g.fillStyle = `rgb(${p.c})`;
      const s = p.s * (0.7 + 0.5 * k);
      g.fillRect(Math.cos(a) * p.r * cam.s, Math.sin(a) * p.r * cam.s, s, s / tilt);
    }
    g.restore();

    g.globalCompositeOperation = 'source-over'; g.globalAlpha = 1;
    const vig = g.createRadialGradient(W / 2, H / 2, H * 0.45, W / 2, H / 2, H * 1.05);
    vig.addColorStop(0, 'rgba(0,0,0,0)'); vig.addColorStop(1, 'rgba(0,0,0,0.62)');
    g.fillStyle = vig; g.fillRect(0, 0, W, H);
    g.fillStyle = noisePattern; g.fillRect(0, 0, W, H);
  }

  // ---------------------------------------------------------- terminals
  // A step is { at, cmd, cps?, ps? } (typed), { at, out: [html…], gap? }
  // (lines appear one by one) or { at, ask: html, type: text, typeAt, cps? }.
  function termHtml(term, lt) {
    let html = '';
    const steps = term.steps;
    for (let i = 0; i < steps.length; i++) {
      const st = steps[i];
      if (lt < st.at) break;
      const nextAt = i + 1 < steps.length ? steps[i + 1].at : Infinity;
      const blink = Math.floor(lt * 2) % 2 === 0;
      if (st.cmd !== undefined) {
        const n = Math.floor(clamp((lt - st.at) * (st.cps || 36), 0, st.cmd.length));
        const typing = n < st.cmd.length;
        const cur = lt < nextAt && (typing || blink) ? '<span class="cur"></span>' : '';
        html += `<div class="ln"><span class="ps">${st.ps || '$'}</span> <span class="cmd">${esc(st.cmd.slice(0, n))}</span>${cur}</div>`;
      } else if (st.out) {
        const gap = st.gap ?? 0.07;
        for (let j = 0; j < st.out.length; j++) {
          if (lt < st.at + j * gap) break;
          html += `<div class="ln">${st.out[j] || '&nbsp;'}</div>`;
        }
      } else if (st.ask !== undefined) {
        const n = Math.floor(clamp((lt - st.typeAt) * (st.cps || 7), 0, st.type.length));
        const cur = lt < nextAt && (n < st.type.length ? true : blink) ? '<span class="cur"></span>' : '';
        html += `<div class="ln">${st.ask}<span class="typed">${esc(st.type.slice(0, n))}</span>${cur}</div>`;
      }
    }
    return html;
  }

  // -------------------------------------------------------------- setup
  let scenes = [], anims = [], terms = [], subEl, ready = false;
  function init() {
    scenes = TL.scenes.map((s, i) => ({ ...s, i, el: document.getElementById(s.id), last: i === TL.scenes.length - 1 }));
    const startOf = (el) => {
      const sec = el.closest('.scene');
      const sc = sec && scenes.find((s) => s.el === sec);
      return sc ? sc.start : 0;
    };
    anims = document.getAnimations().map((a) => ({ a, start: startOf(a.effect.target) }));
    for (const { a } of anims) a.pause();
    terms = Object.entries(TL.terms).map(([id, term]) => {
      const el = document.getElementById(id);
      return { term, view: el.querySelector('.view'), body: el.querySelector('.body'), start: startOf(el), cache: null };
    });
    subEl = document.getElementById('sub');
    ready = true;
  }

  window.seek = (t) => {
    if (!ready) return;
    drawSky(t);
    for (const sc of scenes) {
      const lt = t - sc.start;
      const on = lt >= 0 && lt < sc.dur;
      sc.el.style.visibility = on ? 'visible' : 'hidden';
      if (on) {
        const fi = clamp(lt / (sc.i === 0 ? 1.0 : 0.55));
        const fo = clamp((sc.dur - lt) / (sc.last ? 1.6 : 0.45));
        sc.el.style.opacity = smooth(Math.min(fi, fo));
      }
    }
    for (const { a, start } of anims) a.currentTime = Math.max(0, (t - start) * 1000);
    for (const tm of terms) {
      const lt = t - tm.start;
      const html = termHtml(tm.term, lt);
      if (html !== tm.cache) {
        tm.cache = html; tm.body.innerHTML = html;
        // scroll by whole lines, and keep the newest line clear of the bottom
        // edge; clientHeight includes the padding, scrollHeight of the body doesn't
        const padTop = parseFloat(getComputedStyle(tm.view).paddingTop);
        const lh = parseFloat(getComputedStyle(tm.body).lineHeight);
        const over = tm.body.scrollHeight + padTop + 12 - tm.view.clientHeight;
        const shift = over > 0 ? Math.ceil(over / lh) * lh : 0;
        tm.body.style.transform = shift ? `translateY(${-shift}px)` : 'none';
        tm.view.style.clipPath = shift ? `inset(${padTop}px 0 0 0)` : 'none';
      }
    }
    const sub = TL.subs.find((s) => t >= s.a && t < s.b);
    if (sub) {
      if (subEl.textContent !== sub.zh) subEl.textContent = sub.zh;
      subEl.style.opacity = smooth(Math.min((t - sub.a) / 0.3, (sub.b - t) / 0.3));
    } else subEl.style.opacity = 0;
    const end = TL.scenes[TL.scenes.length - 1]; // fade the sky out with the last scene
    document.getElementById('black').style.opacity = Math.max(1 - smooth(t / 0.9), smooth((t - (end.start + end.dur - 1.4)) / 1.3));
  };

  window.ready = document.fonts.ready.then(() => new Promise((resolve) => requestAnimationFrame(() => {
    init();
    const q = new URLSearchParams(location.search);
    if (q.has('play')) { // manual preview in a normal browser: index.html?play=40
      const from = Number(q.get('play')) || 0, t0 = performance.now();
      const loop = () => { seek(from + (performance.now() - t0) / 1000); requestAnimationFrame(loop); };
      loop();
    } else seek(Number(q.get('t')) || 0);
    resolve(true);
  })));
})();
