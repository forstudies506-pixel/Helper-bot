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
    if (j.status === 'awaiting_profile') { renderProfileConfirm(id, j.detection || {}); return; }
    if (j.status === 'done') { hideProfileConfirm(); renderResult(j); go.disabled = false; return; }
    setTimeout(() => poll(id), 900);
  } catch (err) {
    showError('Lost contact with the server. ' + err.message);
    go.disabled = false;
  }
}

let _profileShownFor = null;
function hideProfileConfirm() {
  const box = $('profile-confirm');
  box.classList.add('hidden');
  box.innerHTML = '';
  _profileShownFor = null;
}
function renderProfileConfirm(id, det) {
  if (_profileShownFor === id) return; // already shown; don't rebuild under the poll
  _profileShownFor = id;
  const box = $('profile-confirm');
  box.innerHTML = '';
  const opts = det.options || [];
  const chosen = det.detected || 'generic';
  const confident = !!det.confident;

  const head = el('div', 'pc-head');
  head.append(el('span', 'pc-eyebrow', 'What is this project?'));
  const chosenLabel = (opts.find((o) => o.slug === chosen) || {}).label || 'General web project';
  head.append(el('h3', 'pc-title', confident ? `Detected: ${chosenLabel}` : `Best guess: ${chosenLabel}`));
  head.append(el('p', 'pc-sub', confident
    ? 'Confirm the type so the hardening is tailored to it, or pick another.'
    : 'Not fully sure — pick the closest type so the measures fit your product.'));
  box.append(head);

  const grid = el('div', 'pc-grid');
  opts.forEach((o) => {
    const card = el('button', 'pc-opt glass');
    card.type = 'button';
    card.dataset.slug = o.slug;
    if (o.slug === chosen) card.classList.add('sel');
    card.append(el('span', 'pc-opt-label', o.label));
    card.append(el('span', 'pc-opt-sum', o.summary || ''));
    card.addEventListener('click', () => {
      grid.querySelectorAll('.pc-opt').forEach((c) => c.classList.remove('sel'));
      card.classList.add('sel');
    });
    grid.append(card);
  });
  box.append(grid);

  const btn = el('button', 'pc-go glass', 'Harden for this type →');
  btn.type = 'button';
  btn.addEventListener('click', async () => {
    const sel = grid.querySelector('.pc-opt.sel');
    const slug = sel ? sel.dataset.slug : chosen;
    btn.disabled = true;
    btn.textContent = 'Hardening…';
    try {
      const r = await fetch('/api/jobs/' + id + '/profile', {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ profile: slug }),
      });
      if (!r.ok) { const e = await r.json().catch(() => ({})); throw new Error(e.error || 'could not start hardening'); }
      hideProfileConfirm();
      poll(id);
    } catch (err) {
      btn.disabled = false;
      btn.textContent = 'Harden for this type →';
      showError(err.message);
    }
  });
  box.append(btn);
  box.classList.remove('hidden');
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

  const tailored = d.profile && d.profile.label ? `Tailored for a ${d.profile.label.toLowerCase()} · ` : '';
  $('proof-sub').textContent =
    `${tailored}${d.files_checked} files checked, ${d.files_changed} changed · ${d.added.length} files added · ${d.total} findings across ${d.entry_points} entry points`;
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

/* ---- choreographed intro reveal ---- */
(function () {
  const root = document.documentElement;
  root.classList.add('anim');
  const start = () => requestAnimationFrame(() => requestAnimationFrame(() => root.classList.add('ready')));
  if (document.readyState === 'complete') start();
  else addEventListener('load', start, { once: true });
  // safety net: never leave content hidden
  setTimeout(() => root.classList.add('ready'), 1200);
})();

/* ---- custom cursor (precise dot + eased trailing ring) + background light-pool ---- */
(function () {
  const fine = matchMedia('(hover:hover) and (pointer:fine)').matches;
  const reduce = matchMedia('(prefers-reduced-motion:reduce)').matches;
  if (!fine || reduce) return;
  const glow = document.getElementById('glow');
  const cursor = document.getElementById('cursor');
  const dot = cursor && cursor.querySelector('.c-dot');
  const ring = cursor && cursor.querySelector('.c-ring');
  if (!cursor || !dot || !ring) return;
  document.documentElement.classList.add('has-cursor');

  const HOT = 'a,button,input,label,select,textarea,.chip,[role=button]';
  let tx = innerWidth / 2, ty = innerHeight / 2;   // true pointer (dot)
  let rx = tx, ry = ty;                             // ring, eased behind
  let gx = tx, gy = ty;                             // glow, eased softer
  let raf = 0, shown = false;

  function loop() {
    rx += (tx - rx) * 0.2;  ry += (ty - ry) * 0.2;   // ring catches up quickly but with lag
    gx += (tx - gx) * 0.1;  gy += (ty - gy) * 0.1;   // glow trails more softly
    dot.style.transform = `translate3d(${tx}px,${ty}px,0)`;
    ring.style.transform = `translate3d(${rx}px,${ry}px,0)`;
    if (glow) { glow.style.setProperty('--mx', gx.toFixed(1) + 'px'); glow.style.setProperty('--my', gy.toFixed(1) + 'px'); }
    const settled = Math.abs(tx - rx) < 0.3 && Math.abs(ty - ry) < 0.3 && Math.abs(tx - gx) < 0.3 && Math.abs(ty - gy) < 0.3;
    raf = settled ? 0 : requestAnimationFrame(loop);
  }
  addEventListener('pointermove', (e) => {
    tx = e.clientX; ty = e.clientY;
    if (!shown) { shown = true; rx = gx = tx; ry = gy = ty; if (glow) glow.classList.add('on'); }
    if (!raf) raf = requestAnimationFrame(loop);
  }, { passive: true });
  addEventListener('pointerover', (e) => { if (e.target.closest && e.target.closest(HOT)) cursor.classList.add('hot'); }, { passive: true });
  addEventListener('pointerout', (e) => { if (e.target.closest && e.target.closest(HOT)) cursor.classList.remove('hot'); }, { passive: true });
  addEventListener('pointerdown', () => cursor.classList.add('down'), { passive: true });
  addEventListener('pointerup', () => cursor.classList.remove('down'), { passive: true });
  document.addEventListener('mouseleave', () => { cursor.style.opacity = '0'; if (glow) glow.classList.remove('on'); });
  document.addEventListener('mouseenter', () => { cursor.style.opacity = '1'; });
})();
