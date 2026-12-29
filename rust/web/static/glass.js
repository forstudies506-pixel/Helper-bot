'use strict';
/* ---- liquid glass ----
   Used the way Apple uses it: only on the controls that float above the page, never on cards or text.

   Everything that moves here moves by "transform" alone, worked out in advance and handed to the browser's
   compositor. It then runs at the screen's own rate (60, 120 or more) even while the page is busy. */

/* A highlight that slides behind the chosen item. Its two edges are separate springs: the front one is stiffer,
   so the shape stretches towards where it is going and then gathers itself. To move two edges without ever
   changing a width, one rounded window (o) gives the left end and a second inside it (i) gives the right end.
   Inside them is a second copy of the words, held still, so the colour changes exactly at the glass edge. */
const FRONT = { k: 520, c: 40 }, BACK = { k: 230, c: 23 };
class Slider {
  constructor(box) {
    this.box = box;
    this.o = el('span', 'pill');
    this.o.setAttribute('aria-hidden', 'true');
    this.i = el('span', 'pill-in');
    this.rim = el('span', 'pill-rim');
    this.words = el('span', 'pill-words');
    this.i.append(this.words, this.rim);
    this.o.append(this.i);
    box.append(this.o);
    this.at = null; // { l, r, t }
    this.v = { l: 0, r: 0, t: 0 };
    this.run = null;
  }
  // The box or its words changed size: measure again.
  measure(items) {
    const w = this.box.clientWidth, h = this.box.clientHeight, first = items[0];
    this.w = w;
    if (!first) return;
    this.o.style.height = this.i.style.height = this.rim.style.height = first.offsetHeight + 'px';
    this.words.style.height = h + 'px';
    this.words.replaceChildren(...items.map((it) => {
      const s = el('span', null, it.textContent.trim());
      s.style.left = it.offsetLeft + 'px'; s.style.top = it.offsetTop + 'px'; s.style.width = it.offsetWidth + 'px'; s.style.height = it.offsetHeight + 'px';
      return s;
    }));
  }
  frames({ l, r, t }) {
    const x = r - l - this.w, tr = (a, b) => `translate(${a.toFixed(2)}px,${b.toFixed(2)}px)`;
    return [[this.o, tr(l, t)], [this.i, tr(x, 0)], [this.rim, tr(-x, 0)], [this.words, tr(this.w - r, -t)]];
  }
  place(p) {
    this.at = p;
    for (const [e, f] of this.frames(p)) e.style.transform = f;
  }
  // Where it is this instant, also halfway through a move, so a new move carries on from there.
  now() {
    const run = this.run;
    if (!run) return { p: this.at, v: this.v };
    const n = Math.min(run.path.length - 1, Math.max(0, Math.round((run.anims[0].currentTime || 0) / run.step)));
    const p = run.path[n], q = run.path[Math.min(n + 1, run.path.length - 1)], s = run.step / 1000;
    return { p, v: { l: (q.l - p.l) / s, r: (q.r - p.r) / s, t: (q.t - p.t) / s } };
  }
  stop() {
    if (!this.run) return;
    const { p, v } = this.now();
    this.run.anims.forEach((a) => a.cancel());
    this.run = null;
    this.v = v;
    this.place(p);
  }
  go(to, still) {
    if (!this.at || still || Prefs.calm()) { this.stop(); this.v = { l: 0, r: 0, t: 0 }; this.place(to); return; }
    const { p, v } = this.now();
    this.stop();
    const right = to.l + to.r >= p.l + p.r, spring = { l: right ? BACK : FRONT, r: right ? FRONT : BACK, t: BACK }, path = [p], dt = 1 / 480;
    const s = { ...p }, u = { ...v };
    for (let n = 1; n < 480; n++) {
      let quiet = true;
      for (const e of ['l', 'r', 't']) {
        u[e] += (spring[e].k * (to[e] - s[e]) - spring[e].c * u[e]) * dt;
        s[e] += u[e] * dt;
        if (Math.abs(to[e] - s[e]) > 0.05 || Math.abs(u[e]) > 2) quiet = false;
      }
      if (n % 4 === 0) path.push({ ...s }); // one key frame every 1/120 s
      if (quiet) break;
    }
    path.push({ ...to });
    const step = 1000 / 120, keys = path.map((q) => this.frames(q)), time = (path.length - 1) * step;
    this.place(to);
    this.v = { l: 0, r: 0, t: 0 };
    const anims = keys[0].map(([e], n) => e.animate(keys.map((k) => ({ transform: k[n][1] })), { duration: time, easing: 'linear' }));
    const run = (this.run = { path, step, anims });
    anims[0].finished.then(() => { if (this.run === run) this.run = null; }).catch(() => {});
  }
}

const itemsOf = (box) => [...box.children].filter((c) => !c.classList.contains('pill'));
function slide(box, target, still) {
  const s = box.slider;
  box.classList.toggle('none', !target); // a page that has no tab of its own
  if (!s || !target || !target.offsetWidth) return;
  if (s.w !== box.clientWidth || !s.at) { s.measure(itemsOf(box)); still = true; }
  s.go({ l: target.offsetLeft, r: target.offsetLeft + target.offsetWidth, t: target.offsetTop }, still);
}
const resized = new ResizeObserver((es) => es.forEach(({ target: b }) => { if (b.slider && b.clientWidth) { b.slider.measure(itemsOf(b)); slide(b, b.pillTarget(), true); } if (b.dataset.lens) lens(b); }));
// find() returns the item the highlight belongs behind.
function pill(box, find) {
  box.slider = new Slider(box);
  box.pillTarget = find;
  slide(box, find(), true);
  resized.observe(box);
  draggable(box);
}

/* Press it and it lifts; drag it and it follows your finger, then settles on the nearest item. */
let held = null; // the control being pressed, if any
addEventListener('pointerup', (e) => held && held(e));
addEventListener('pointercancel', (e) => held && held(e));
function draggable(box) {
  let from = null, raf = 0, aim = 0, dragged = false;
  const s = box.slider, near = (x) => itemsOf(box).reduce((a, b) => (Math.abs(b.offsetLeft + b.offsetWidth / 2 - x) < Math.abs(a.offsetLeft + a.offsetWidth / 2 - x) ? b : a));
  const oneRow = () => { const all = itemsOf(box); return all.every((i) => i.offsetTop === all[0].offsetTop); };
  function follow() {
    const it = near(aim), half = it.offsetWidth / 2, p = s.at, lo = itemsOf(box)[0].offsetLeft, hi = Math.max(...itemsOf(box).map((i) => i.offsetLeft + i.offsetWidth));
    const x = Math.min(hi - half, Math.max(lo + half, aim)), to = { l: x - half, r: x + half, t: it.offsetTop }, right = to.l > p.l;
    const ease = (a, b, k) => a + (b - a) * k;
    s.place({ l: ease(p.l, to.l, right ? 0.22 : 0.42), r: ease(p.r, to.r, right ? 0.42 : 0.22), t: to.t });
    raf = from ? requestAnimationFrame(follow) : 0;
  }
  box.addEventListener('pointerdown', (e) => { if (e.button || !oneRow()) return; from = { x: e.clientX, id: e.pointerId }; dragged = false; held = end; box.classList.add('pressed'); });
  box.addEventListener('pointermove', (e) => {
    if (!from || e.pointerId !== from.id) return;
    // Page zoom (the text size setting) changes how far a pixel is.
    const r = box.getBoundingClientRect(), k = box.offsetWidth / r.width;
    aim = (e.clientX - r.left) * k;
    if (!dragged && Math.abs(e.clientX - from.x) > 7) { dragged = true; box.setPointerCapture(from.id); s.stop(); if (!raf) raf = requestAnimationFrame(follow); }
  });
  const end = (e) => {
    if (!from || e.pointerId !== from.id) return;
    from = held = null;
    box.classList.remove('pressed');
    if (!dragged) return;
    const it = e.type === 'pointerup' ? near(aim) : box.pillTarget();
    setTimeout(() => { dragged = false; }, 0);
    if (it === box.pillTarget()) slide(box, it); else { box.chosen = true; it.click(); box.chosen = false; }
  };
  // The browser's own click after a drag would land on whatever is under the finger.
  box.addEventListener('click', (e) => { if (dragged && !box.chosen) { e.preventDefault(); e.stopPropagation(); } }, true);
  box.addEventListener('dragstart', (e) => e.preventDefault());
}

/* A switch, with the same stretching knob. */
function knob(input) {
  const box = el('span', 'sw');
  input.replaceWith(box);
  box.append(input);
  const s = (box.slider = new Slider(box)), set = (still) => s.go(input.checked ? { l: 23, r: 57, t: 3 } : { l: 3, r: 37, t: 3 }, still);
  s.w = 60;
  set(true);
  input.addEventListener('change', () => set());
  return box;
}

/* Real glass bends what is behind it near its edge. Chromium can do that with a displacement picture made for the
   control's exact size; other browsers get the same glass without the bend. */
const BENDS = !!window.chrome && CSS.supports('backdrop-filter', 'url(#a)');
const NS = 'http://www.w3.org/2000/svg';
let bank = null, lenses = 0;
function lens(box) {
  if (!BENDS || !box.offsetWidth) return;
  const w = box.offsetWidth, h = box.offsetHeight, key = w + 'x' + h;
  if (box.dataset.size === key) return;
  box.dataset.size = key;
  const c = document.createElement('canvas'), R = Math.min(h / 2, w / 2), edge = Math.min(15, R);
  c.width = w; c.height = h;
  const g = c.getContext('2d'), im = g.createImageData(w, h);
  for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) {
    // Distance in from the edge of the capsule, and which way "in" is.
    const px = x + 0.5, py = y + 0.5, cx = Math.min(w - R, Math.max(R, px)), dx = px - cx, dy = py - h / 2, d = Math.hypot(dx, dy) || 1, inn = Math.max(0, R - d);
    const k = inn < edge ? Math.pow(1 - inn / edge, 2.2) : 0, n = (y * w + x) * 4;
    im.data[n] = 128 - (dx / d) * k * 127; im.data[n + 1] = 128 - (dy / d) * k * 127; im.data[n + 2] = 128; im.data[n + 3] = 255;
  }
  g.putImageData(im, 0, 0);
  if (!bank) { bank = document.createElementNS(NS, 'svg'); bank.setAttribute('class', 'unseen'); bank.setAttribute('aria-hidden', 'true'); document.body.append(bank); }
  const id = box.dataset.lens === '1' ? (box.dataset.lens = 'lens' + ++lenses) : box.dataset.lens, make = (t, a, kids = []) => { const e = document.createElementNS(NS, t); for (const k in a) e.setAttribute(k, a[k]); e.append(...kids); return e; };
  const old = document.getElementById(id);
  if (old) old.remove();
  bank.append(make('filter', { id, x: 0, y: 0, width: w, height: h, filterUnits: 'userSpaceOnUse', primitiveUnits: 'userSpaceOnUse', 'color-interpolation-filters': 'sRGB' }, [
    make('feImage', { href: c.toDataURL(), x: 0, y: 0, width: w, height: h, result: 'map', preserveAspectRatio: 'none' }),
    make('feDisplacementMap', { in: 'SourceGraphic', in2: 'map', scale: 26, xChannelSelector: 'R', yChannelSelector: 'G' }),
  ]));
  box.style.setProperty('--bend', `url(#${id})`);
}
document.querySelectorAll('[data-lens]').forEach((b) => { lens(b); resized.observe(b); });

/* ---- the best frame rate this device can hold ----
   Movement already runs at the screen's own rate. If a device still can't keep up, let go of the least
   noticeable things first: the bend in the glass, then the drifting light and moving grain. */
const Pace = {
  level: 0, fps: 0,
  watch(ms = 1400) {
    return new Promise((ok) => {
      const gaps = [];
      let last = 0, end = 0;
      const tick = (t) => {
        if (document.hidden) return ok(null);
        if (last) gaps.push(t - last); else end = t + ms;
        last = t;
        if (t < end) return requestAnimationFrame(tick);
        gaps.sort((a, b) => a - b);
        const mid = gaps[gaps.length >> 1], slow = gaps.filter((x) => x > 24).length / gaps.length;
        // A window that isn't on screen is slowed to a crawl by the browser. That says nothing about the device.
        ok(mid > 90 ? null : { fps: Math.round(1000 / mid), slow });
      };
      requestAnimationFrame(tick);
    });
  },
  async tune() {
    for (let n = 0; n < 3 && this.level < 2; n++) {
      const r = await this.watch();
      if (!r) return;
      this.fps = r.fps;
      if (r.slow < 0.2) return;
      document.documentElement.dataset.pace = ++this.level;
    }
  },
};
