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

/* ---- generated hero animation: a rotating particle sphere in WebGL ---- */
(function () {
  const canvas = document.getElementById('hero-fx');
  if (!canvas) return;
  const gl = canvas.getContext('webgl', { alpha: true, antialias: true, premultipliedAlpha: false });
  if (!gl) return; // no WebGL → the page keeps its static grid, nothing added
  const reduce = matchMedia('(prefers-reduced-motion:reduce)').matches;

  // --- point cloud: a Fibonacci sphere, plus a sparser outer orbit shell ---
  const N = 3400;
  const pos = new Float32Array(N * 3);
  const rnd = new Float32Array(N);
  const golden = Math.PI * (3 - Math.sqrt(5));
  for (let i = 0; i < N; i++) {
    const outer = i % 7 === 0;            // ~1 in 7 sits on a larger, looser shell
    const r = outer ? 1.32 + Math.random() * 0.1 : 1.0;
    const y = 1 - (i / (N - 1)) * 2;
    const rad = Math.sqrt(Math.max(0, 1 - y * y));
    const th = golden * i;
    pos[i * 3] = Math.cos(th) * rad * r;
    pos[i * 3 + 1] = y * r;
    pos[i * 3 + 2] = Math.sin(th) * rad * r;
    rnd[i] = Math.random();
  }

  const vsrc = `
    attribute vec3 aPos; attribute float aRnd;
    uniform mat3 uRot; uniform vec2 uView; uniform float uOffset;
    varying float vDepth; varying float vRnd;
    void main(){
      vec3 p = uRot * aPos;
      float z = p.z + 3.0;
      float persp = 1.9 / z;
      vec2 xy = p.xy * persp * 0.62;
      xy.x *= uView.y / uView.x;
      xy.x += uOffset;
      gl_Position = vec4(xy, 0.0, 1.0);
      vDepth = p.z; vRnd = aRnd;
      gl_PointSize = persp * (2.4 + aRnd * 2.6) * (uView.y / 620.0);
    }`;
  const fsrc = `
    precision mediump float;
    varying float vDepth; varying float vRnd;
    uniform vec3 uColor; uniform float uTime;
    void main(){
      vec2 c = gl_PointCoord - 0.5;
      float d = length(c);
      if (d > 0.5) discard;
      float soft = smoothstep(0.5, 0.06, d);
      float front = clamp((vDepth + 1.35) * 0.43, 0.0, 1.0); // back ~0 .. front ~1
      vec3 deep = vec3(0.80, 0.29, 0.03);   // burnt orange (near points)
      vec3 lite = vec3(0.97, 0.66, 0.34);   // light orange (far points)
      vec3 col = mix(lite, deep, front);
      float a = soft * mix(0.20, 1.0, front);
      a *= 0.80 + 0.20 * sin(uTime * 1.3 + vRnd * 28.0); // gentle twinkle
      gl_FragColor = vec4(col, a);
    }`;
  function sh(t, s) { const o = gl.createShader(t); gl.shaderSource(o, s); gl.compileShader(o); return o; }
  const prog = gl.createProgram();
  gl.attachShader(prog, sh(gl.VERTEX_SHADER, vsrc));
  gl.attachShader(prog, sh(gl.FRAGMENT_SHADER, fsrc));
  gl.linkProgram(prog);
  if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) return;
  gl.useProgram(prog);

  const bp = gl.createBuffer(); gl.bindBuffer(gl.ARRAY_BUFFER, bp); gl.bufferData(gl.ARRAY_BUFFER, pos, gl.STATIC_DRAW);
  const aPos = gl.getAttribLocation(prog, 'aPos'); gl.enableVertexAttribArray(aPos); gl.vertexAttribPointer(aPos, 3, gl.FLOAT, false, 0, 0);
  const br = gl.createBuffer(); gl.bindBuffer(gl.ARRAY_BUFFER, br); gl.bufferData(gl.ARRAY_BUFFER, rnd, gl.STATIC_DRAW);
  const aRnd = gl.getAttribLocation(prog, 'aRnd'); gl.enableVertexAttribArray(aRnd); gl.vertexAttribPointer(aRnd, 1, gl.FLOAT, false, 0, 0);

  const uRot = gl.getUniformLocation(prog, 'uRot');
  const uView = gl.getUniformLocation(prog, 'uView');
  const uColor = gl.getUniformLocation(prog, 'uColor');
  const uTime = gl.getUniformLocation(prog, 'uTime');
  const uOffset = gl.getUniformLocation(prog, 'uOffset');
  gl.uniform3f(uColor, 0.925, 0.416, 0.102); // #ec6a1a
  gl.enable(gl.BLEND);
  gl.blendFunc(gl.SRC_ALPHA, gl.ONE_MINUS_SRC_ALPHA);

  let W = 0, H = 0;
  function resize() {
    const dpr = Math.min(1.5, devicePixelRatio || 1);
    W = Math.floor(innerWidth * dpr); H = Math.floor(innerHeight * dpr);
    canvas.width = W; canvas.height = H;
    gl.viewport(0, 0, W, H);
    gl.uniform2f(uView, W, H);
    gl.uniform1f(uOffset, innerWidth > 900 ? 0.4 : 0.0); // push the sphere right of the text on desktop
  }
  resize();
  addEventListener('resize', resize, { passive: true });

  // rotation state: auto yaw + a tilt that eases toward the cursor
  let yaw = 0.4, pitch = -0.15, tYaw = 0.4, tPitch = -0.15, last = performance.now();
  addEventListener('pointermove', (e) => {
    const nx = e.clientX / innerWidth - 0.5, ny = e.clientY / innerHeight - 0.5;
    tYaw = 0.4 + nx * 0.9;
    tPitch = -0.15 - ny * 0.7;
  }, { passive: true });

  function rotMat(y, p) {
    const cy = Math.cos(y), sy = Math.sin(y), cx = Math.cos(p), sx = Math.sin(p);
    // Ry * Rx  (column-major mat3)
    return new Float32Array([
      cy, sy * sx, -sy * cx,
      0, cx, sx,
      sy, -cy * sx, cy * cx,
    ]);
  }

  function frame(now) {
    const dt = Math.min(0.05, (now - last) / 1000); last = now;
    yaw += dt * 0.12 + (tYaw - yaw) * 0.04;      // steady spin + eased pull toward cursor
    pitch += (tPitch - pitch) * 0.05;
    gl.uniformMatrix3fv(uRot, false, rotMat(yaw, pitch));
    gl.uniform1f(uTime, now / 1000);
    gl.clear(gl.COLOR_BUFFER_BIT);
    gl.drawArrays(gl.POINTS, 0, N);
    if (running) raf = requestAnimationFrame(frame);
  }

  // run only when visible: pause off-tab, and fade/stop once scrolled past the hero
  let running = false, raf = 0;
  function start() { if (!running) { running = true; last = performance.now(); raf = requestAnimationFrame(frame); } }
  function stop() { running = false; cancelAnimationFrame(raf); }
  gl.clearColor(0, 0, 0, 0);

  if (reduce) { gl.uniformMatrix3fv(uRot, false, rotMat(0.5, -0.15)); gl.uniform1f(uTime, 0); gl.clear(gl.COLOR_BUFFER_BIT); gl.drawArrays(gl.POINTS, 0, N); canvas.classList.add('on'); return; }

  requestAnimationFrame(() => { canvas.classList.add('on'); start(); });
  document.addEventListener('visibilitychange', () => { document.hidden ? stop() : start(); });
  addEventListener('scroll', () => {
    const f = Math.max(0, 1 - scrollY / (innerHeight * 0.7));
    canvas.style.opacity = f.toFixed(2);
    if (f <= 0.02) stop(); else start();
  }, { passive: true });
})();
