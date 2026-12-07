'use strict';
const $ = (id) => document.getElementById(id);

const form = $('form'), urlInput = $('url'), go = $('go');
const runSec = $('run'), resultSec = $('result');

document.querySelectorAll('.chip').forEach((c) =>
  c.addEventListener('click', () => { urlInput.value = c.dataset.url; urlInput.focus(); }));

form.addEventListener('submit', async (e) => {
  e.preventDefault();
  const url = urlInput.value.trim();
  if (!url) return;
  go.disabled = true;
  resultSec.classList.add('hidden');
  runSec.classList.remove('hidden');
  $('run-error').classList.add('hidden');
  $('run-repo').textContent = 'Starting…';
  $('run-meta').textContent = '';
  $('stages').innerHTML = '';
  try {
    const r = await fetch('/api/jobs', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ url }),
    });
    const data = await r.json();
    if (!r.ok) throw new Error(data.error || 'Could not start.');
    $('run-repo').textContent = data.repo;
    poll(data.id);
  } catch (err) {
    showError(err.message);
    go.disabled = false;
  }
});

function showError(msg) {
  const e = $('run-error');
  e.textContent = msg;
  e.classList.remove('hidden');
}

const STAGE_SVG = {
  pending: '<svg viewBox="0 0 24 24" aria-hidden="true"><circle class="ring-track" cx="12" cy="12" r="10"/></svg>',
  active: '<svg viewBox="0 0 24 24" aria-hidden="true"><circle class="ring-track" cx="12" cy="12" r="10"/><path class="spin arc" d="M12 2a10 10 0 0 1 7.07 2.93"/></svg>',
  done: '<svg viewBox="0 0 24 24" aria-hidden="true"><circle class="disc" cx="12" cy="12" r="11" fill="var(--accent)"/><path class="tick" d="M7 12.4l3.3 3.3L17 8.6"/></svg>',
};
let _stageSig = '';
function renderStages(stages, current, status) {
  const ol = $('stages');
  const names = stages.map((s) => s.id);
  const idx = names.indexOf(current);
  // Memo: only rebuild (and re-fire the done/check animations) when state actually changes.
  const sig = idx + '|' + status + '|' + names.join(',');
  if (sig === _stageSig && ol.childElementCount === stages.length) return;
  _stageSig = sig;
  ol.innerHTML = '';
  stages.forEach((s, i) => {
    const li = document.createElement('li');
    li.className = 'stage';
    let state = 'pending';
    if (status === 'done' || i < idx) { li.classList.add('done'); state = 'done'; }
    else if (i === idx && status !== 'error') { li.classList.add('active'); state = 'active'; }
    const dot = document.createElement('span');
    dot.className = 'dot';
    dot.innerHTML = STAGE_SVG[state];
    const label = document.createElement('span');
    label.textContent = s.label;
    li.append(dot, label);
    ol.appendChild(li);
  });
}

async function poll(id) {
  try {
    const r = await fetch('/api/jobs/' + id);
    const j = await r.json();
    renderStages(j.stages || [], j.stage, j.status);
    if (j.status === 'error') { showError(j.error || 'Something went wrong.'); go.disabled = false; return; }
    if (j.status === 'done') { renderResult(j); go.disabled = false; return; }
    setTimeout(() => poll(id), 900);
  } catch (err) {
    showError('Lost contact with the server. ' + err.message);
    go.disabled = false;
  }
}

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text != null) e.textContent = text;
  return e;
}

function renderResult(j) {
  const d = j.result;
  $('run-meta').textContent = `${d.ref} · ${d.commit} · ${(d.zip_bytes / 1024).toFixed(0)} KB`;
  resultSec.classList.remove('hidden');

  $('proof-sub').textContent =
    `${d.files_checked} files checked, ${d.files_changed} changed · ${d.added.length} files added · ${d.total} findings across ${d.entry_points} entry points`;
  const dl = $('download');
  dl.setAttribute('href', j.download);
  dl.setAttribute('download', '');

  renderScore(d);

  // added files
  $('added-n').textContent = d.added.length;
  const added = $('added');
  added.innerHTML = '';
  d.added.forEach((a) => {
    const li = el('li');
    li.append(el('div', 'p', a.path), el('div', 't', a.title));
    added.appendChild(li);
  });
  const steps = [];
  d.added.forEach((a) => (a.switch_on || []).forEach((s) => steps.push(s)));
  const sw = $('switch');
  if (steps.length) {
    sw.classList.remove('hidden');
    const ol = $('switch-steps');
    ol.innerHTML = '';
    steps.forEach((s) => { const li = el('li'); li.append(frag(s)); ol.appendChild(li); });
  } else { sw.classList.add('hidden'); }

  // code changes
  $('code-n').textContent = d.code.length;
  const code = $('code');
  code.innerHTML = '';
  d.code.forEach((f) => {
    const li = el('li', f.severity);
    const cap = el('div', 'cap');
    cap.append(el('span', 'sev', f.severity), el('span', 'ttl', f.title));
    li.append(cap, el('div', 'where', (f.file || '') + (f.line ? ':' + f.line : '') + (f.cwe ? ' · ' + f.cwe : '')));
    li.append(el('div', 'how', f.fix));
    const sug = f.suggested || f.example;
    if (sug) li.append(el('div', 'sug', sug));
    if (f.rotate) li.append(el('div', 'how', '↻ Rotate this credential — moving it does not un-leak the old value.'));
    code.appendChild(li);
  });

  // outside-the-code actions
  const out = $('outside');
  out.innerHTML = '';
  if (d.outside.length) {
    out.append(el('h4', null, 'Outside the code (' + d.outside.length + ')'));
    const ul = el('ul');
    d.outside.forEach((f) => ul.appendChild(el('li', null, f.title + ' — ' + f.fix)));
    out.appendChild(ul);
  }

  $('report').textContent = d.report_md || '';
  resultSec.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

const reduce = matchMedia('(prefers-reduced-motion:reduce)').matches;

function band(s) {
  return s < 40 ? ['var(--crit)', 'At risk'] : s < 70 ? ['var(--high)', 'Needs work'] : ['var(--sage-deep)', 'Solid'];
}
function countUp(elm, to, ms) {
  if (reduce) { elm.textContent = to; return; }
  const start = performance.now(), from = parseInt(elm.textContent) || 0;
  (function tick(t) {
    const p = Math.min(1, (t - start) / ms);
    elm.textContent = Math.round(from + (to - from) * p);
    if (p < 1) requestAnimationFrame(tick);
  })(performance.now());
}

// Current security rating (before) in the gauge, and the climb to the hardened score.
function renderScore(d) {
  const sc = d.scores;
  const C = 2 * Math.PI * 86;
  const [col, verdict] = band(sc.before);
  $('arc').setAttribute('stroke', col);
  $('arc').style.transition = reduce ? 'none' : 'stroke-dashoffset 1.1s cubic-bezier(.3,.8,.3,1)';
  $('arc').setAttribute('stroke-dashoffset', C);
  requestAnimationFrame(() => $('arc').setAttribute('stroke-dashoffset', C * (1 - sc.before / 100)));
  countUp($('scoreNum'), sc.before, 1000);
  const vt = $('vtag'); vt.textContent = verdict; vt.style.background = col;

  $('fromLabel').textContent = 'from ' + sc.before;
  $('plus').textContent = '+' + (sc.with_patch - sc.before);
  countUp($('toNum'), sc.with_patch, 1100);

  const rows = [
    ['Now (your code)', sc.before, 'where the repo stands today'],
    ['+ added files', sc.now, 'firewall, headers, CI — added, nothing changed'],
    ['+ switch-on steps', sc.switched_on, 'connect the added files (2–3 lines)'],
    ['+ code fixes', sc.with_patch, 'apply the suggested patch yourself'],
  ];
  const l = $('ladder'); l.innerHTML = '';
  rows.forEach((r, i) => {
    const row = el('div', 'lstep');
    const fill = el('div', 'lfill');
    const track = el('div', 'ltrack'); track.append(fill);
    row.append(el('span', 'lk', r[0]), track, el('span', 'lv', String(r[1])));
    row.title = r[2];
    l.append(row);
    setTimeout(() => { fill.style.width = r[1] + '%'; }, reduce ? 0 : 120 * i + 200);
  });
}

// render text that may contain `code` spans and ```fenced``` blocks, safely (no HTML injection)
function frag(text) {
  const wrap = document.createDocumentFragment();
  const parts = String(text).split(/```/);
  parts.forEach((part, i) => {
    if (i % 2 === 1) { const pre = el('code'); pre.textContent = part.replace(/^\w*\n/, '').trim(); wrap.append(pre); return; }
    part.split(/`/).forEach((seg, k) => {
      if (k % 2 === 1) wrap.append(el('code', null, seg));
      else if (seg) wrap.append(document.createTextNode(seg));
    });
  });
  return wrap;
}

/* ---- glass: click a control → opaque orange (chips are single-select) ---- */
document.addEventListener('click', (e) => {
  const g = e.target.closest('.glass');
  if (!g || g.tagName === 'INPUT') return;
  if (g.classList.contains('chip')) document.querySelectorAll('.chip').forEach((c) => c.classList.remove('lit'));
  g.classList.add('lit');
});

/* ---- animated grainy neon pixel-block background (cursor-reactive, low-RAM) ---- */
(function () {
  const cv = document.getElementById('bg');
  if (!cv) return;
  const ctx = cv.getContext('2d', { alpha: false, desynchronized: true });
  const reduce = matchMedia('(prefers-reduced-motion:reduce)').matches;
  const HUES = [320, 182, 50, 128, 0, 210, 280];
  let dpr, W, H, cell, cols, rows, col, sprites, spW, half, base, running = false;
  let mx = -1, my = -1, lx = 0, ly = 0, hasPointer = false;
  const rnd = (s) => (Math.sin(s * 127.1) * 43758.5453) % 1;
  function rr(g, x, y, w, h, r) { g.beginPath(); g.moveTo(x + r, y); g.arcTo(x + w, y, x + w, y + h, r); g.arcTo(x + w, y + h, x, y + h, r); g.arcTo(x, y + h, x, y, r); g.arcTo(x, y, x + w, y, r); g.closePath(); }
  function bakeSprites() {
    sprites = {}; spW = Math.round(cell * 2.0); half = spW / 2;
    for (const hue of HUES) {
      const o = document.createElement('canvas'); o.width = o.height = spW;
      const g = o.getContext('2d'); g.translate(half, half);
      const s = cell * 0.8, r = s * 0.16;
      g.shadowBlur = cell * 0.6; g.shadowColor = `hsl(${hue},95%,60%)`; g.fillStyle = `hsl(${hue},90%,60%)`;
      rr(g, -s / 2, -s / 2, s, s, r); g.fill(); g.shadowBlur = 0; rr(g, -s / 2, -s / 2, s, s, r); g.fill();
      sprites[hue] = o;
    }
  }
  function build() {
    dpr = Math.min(1, devicePixelRatio || 1) * 0.5;
    W = cv.width = Math.floor(innerWidth * dpr); H = cv.height = Math.floor(innerHeight * dpr);
    cell = Math.max(14, Math.round(18 * dpr));
    cols = Math.ceil(W / cell) + 1; rows = Math.ceil(H / cell) + 1;
    const n = cols * rows;
    col = { on: new Uint8Array(n), hue: new Uint8Array(n), sz: new Float32Array(n), ph: new Float32Array(n), sp: new Float32Array(n), am: new Float32Array(n) };
    for (let c = 0; c < cols; c++) for (let r = 0; r < rows; r++) {
      const i = c * rows + r;
      if (Math.abs(rnd(c * 31.7 + r * 7.3)) > 0.4) {
        col.on[i] = 1;
        col.hue[i] = (Math.abs(rnd(c * 5.1 + r * 2.9)) * HUES.length) | 0;
        col.sz[i] = 0.4 + Math.abs(rnd(c * 7.7 + r * 3.1)) * 0.6;
        col.ph[i] = Math.abs(rnd(c * 2.2 + r * 9.1)) * 6.28;
        col.sp[i] = 0.35 + Math.abs(rnd(c * 1.7 + r * 5.5)) * 1.2;
        const a = Math.abs(rnd(c * 4.3 + r * 2.7)); col.am[i] = a * a;
      }
    }
    bakeSprites(); buildBase();
  }
  function buildBase() {
    base = document.createElement('canvas'); base.width = W; base.height = H;
    const g = base.getContext('2d'); g.globalCompositeOperation = 'lighter';
    for (let c = 0; c < cols; c++) for (let r = 0; r < rows; r++) {
      const i = c * rows + r; if (!col.on[i]) continue;
      const s = spW * col.sz[i]; g.globalAlpha = 0.12 + 0.05 * col.am[i];
      g.drawImage(sprites[HUES[col.hue[i]]], c * cell + cell / 2 - s / 2, r * cell + cell / 2 - s / 2, s, s);
    }
  }
  function frame(t) {
    const tt = t / 1000;
    ctx.globalCompositeOperation = 'source-over'; ctx.globalAlpha = 1;
    ctx.fillStyle = '#0a0705'; ctx.fillRect(0, 0, W, H);
    ctx.drawImage(base, 0, 0);
    ctx.globalCompositeOperation = 'lighter';
    for (let c = 0; c < cols; c++) for (let r = 0; r < rows; r++) {
      const i = c * rows + r; if (!col.on[i]) continue;
      const pulse = Math.sin(tt * col.sp[i] + col.ph[i]); if (pulse <= 0.55) continue;
      let b = (pulse - 0.55) / 0.45 * (0.5 + 0.5 * col.am[i]); if (b <= 0.04) continue;
      ctx.globalAlpha = b > 1 ? 1 : b;
      const s = spW * col.sz[i];
      ctx.drawImage(sprites[HUES[col.hue[i]]], c * cell + cell / 2 - s / 2, r * cell + cell / 2 - s / 2, s, s);
    }
    if (hasPointer) {
      lx += (mx - lx) * 0.16; ly += (my - ly) * 0.16;
      const bx = lx * dpr, by = ly * dpr, R = 5, cc0 = (bx / cell) | 0, cr0 = (by / cell) | 0;
      for (let dc = -R; dc <= R; dc++) for (let dr = -R; dr <= R; dr++) {
        const c = cc0 + dc, r = cr0 + dr; if (c < 0 || r < 0 || c >= cols || r >= rows) continue;
        const i = c * rows + r; if (!col.on[i]) continue;
        const ex = (c * cell + cell / 2 - bx) / cell, ey = (r * cell + cell / 2 - by) / cell;
        const d = Math.sqrt(ex * ex + ey * ey); if (d > R) continue;
        let b = 1 - d / R; b *= b; if (b <= 0.04) continue;
        ctx.globalAlpha = b; const s = spW * col.sz[i];
        ctx.drawImage(sprites[HUES[col.hue[i]]], c * cell + cell / 2 - s / 2, r * cell + cell / 2 - s / 2, s, s);
      }
    }
    ctx.globalAlpha = 1;
    if (running) requestAnimationFrame(frame);
  }
  addEventListener('pointermove', (e) => { if (!hasPointer) { lx = e.clientX; ly = e.clientY; } mx = e.clientX; my = e.clientY; hasPointer = true; }, { passive: true });
  addEventListener('pointerleave', () => { hasPointer = false; });
  function start() { if (running || reduce) return; running = true; requestAnimationFrame(frame); }
  function stop() { running = false; }
  build();
  if (reduce) frame(0); else start();
  document.addEventListener('visibilitychange', () => { document.hidden ? stop() : start(); });
  let rz; addEventListener('resize', () => { clearTimeout(rz); rz = setTimeout(() => { build(); if (reduce) frame(0); }, 200); });
})();
