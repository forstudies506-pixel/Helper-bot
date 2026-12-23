'use strict';
/* ---- watching the work ----
   A curved track of steps on the left: the current one swings to the front. Beside it, a window onto the
   visitor's own page and code. Everything shown comes from the scan (src/live.rs). The scan is often
   quicker than the eye, so each step stays long enough to be seen, and "Skip to results" jumps ahead. */
const Show = (() => {
  const TITLES = {
    clone: 'Opening your project', leaks: 'Working on your keys', profile: 'Working out what it is', map: 'Working on the ways in',
    harden: 'Working on protection', verify: 'Checking your files are untouched', package: 'Packing it up',
  };
  // Said while the server is still busy with a step.
  const BUSY = {
    clone: 'Fetching a copy from GitHub.', leaks: 'Reading every file and the git history. This is the longest step.', profile: 'Looking at how it is built.',
    map: 'Following every route into your code.', harden: 'Writing the files that fit your project.', verify: 'Comparing every file with the original.', package: 'Building your download.',
  };
  const STEP = 21; // degrees between two steps on the track
  let run = null;

  const body = () => $('win-body');
  const now = (title, sub) => { if (title) $('now-title').textContent = title; $('now-sub').textContent = sub || ''; };
  const name = (t) => { $('win-name').textContent = t || ''; };
  // Waits, unless the visitor has skipped ahead, asked for less movement or started another scan.
  const wait = (me, ms) => new Promise((ok) => {
    if (me.skip || me.dead || Prefs.calm()) return ok();
    const t = setTimeout(done, ms);
    function done() { clearTimeout(t); me.waiting.delete(done); ok(); }
    me.waiting.add(done);
  });
  const hurry = (me) => { me.skip = true; [...me.waiting].forEach((f) => f()); };

  function build(stages) {
    $('wheel-nodes').replaceChildren(...stages.map(() => el('i', 'node')));
    $('stages').replaceChildren(...stages.map((s) => el('li', null, s.label)));
    const span = (stages.length - 1) * STEP, r = 230, at = (a) => `${(r * Math.cos(a * Math.PI / 180)).toFixed(2)} ${(r * Math.sin(a * Math.PI / 180)).toFixed(2)}`;
    for (const id of ['wheel-line', 'wheel-done']) $(id).setAttribute('d', `M${at(0)}A${r} ${r} 0 ${span > 180 ? 1 : 0} 1 ${at(span)}`);
  }
  // Turn the track so step i is at the front. It leads; the others follow in turn.
  function turn(i, n, finished) {
    $('wheel-turn').style.transform = `rotate(${-i * STEP}deg)`;
    $('wheel-done').style.strokeDashoffset = 1 - i / (n - 1);
    [...$('wheel-nodes').children].forEach((d, k) => {
      const off = k - i, a = off * STEP;
      d.className = 'node' + (off < 0 || finished ? ' past' : '') + (off === 0 ? ' here' : '');
      d.style.transitionDelay = `${Math.min(Math.abs(off), 5) * 45}ms`;
      d.style.transform = `rotate(${a}deg) translateX(230px) rotate(${-a}deg)`;
      d.style.opacity = Math.abs(off) > 3 ? 0 : 1 - Math.abs(off) * 0.2;
    });
    [...$('stages').children].forEach((li, k) => { if (k === i) li.setAttribute('aria-current', 'step'); else li.removeAttribute('aria-current'); });
  }

  /* what the window can show */
  const WORDS = /(\/\/.*|#(?![0-9a-f]{3,8}\b).*|\/\*.*?\*\/)|("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|`[^`]*`)|\b(const|let|var|function|return|if|else|for|while|import|from|export|require|async|await|new|class|def|try|catch|throw|public|static|fn|use|pub|on|name|run|uses|steps|jobs)\b/g;
  function paint(text) {
    const c = el('code');
    let at = 0;
    for (const m of text.matchAll(WORDS)) {
      c.append(text.slice(at, m.index), el('span', m[1] ? 'c' : m[2] ? 's' : 'k', m[0]));
      at = m.index + m[0].length;
    }
    c.append(text.slice(at));
    return c;
  }
  function sheet(kind, file, lines, from) {
    // Drop the indentation every line shares, so deep code still fits a small window.
    const texts = lines.filter((l) => typeof l === 'string' && l.trim()), deep = Math.min(...texts.map((l) => l.match(/^ */)[0].length));
    if (texts.length && deep) lines = lines.map((l) => l.slice(deep));
    const s = el('div', 'sheet ' + kind), ol = el('ol');
    lines.forEach((l, k) => { const li = el('li'); li.append(el('span', 'no', from ? from + k : ''), l instanceof Node ? l : paint(l)); ol.append(li); });
    s.append(ol);
    // The new sheet comes in from below as the old one leaves at the top.
    [...body().querySelectorAll('.sheet:not(.out)')].forEach((o) => { o.classList.add('out'); setTimeout(() => o.remove(), Prefs.calm() ? 0 : 420); });
    body().append(s);
    name(file);
    return { s, rows: [...ol.children], ol };
  }
  // Light passes over the lines and stops the eye on the one that matters.
  async function look(me, it) {
    const { s, rows } = sheet('scan', it.file || 'git history', it.lines, it.from), hit = it.hit - it.from;
    s.append(el('div', 'beam'));
    now(null, it.file ? `Reading ${it.file.split('/').pop()}` : 'Reading the git history');
    await wait(me, 260 + 620 * ((hit + 1) / rows.length));
    if (rows[hit]) { rows[hit].classList.add('hit'); s.classList.add('found'); }
    now(null, it.note);
    await wait(me, 1000);
  }
  async function write(me, it) {
    const { s, rows } = sheet('write', it.file, it.lines, 1);
    rows.forEach((r, k) => { r.style.animationDelay = `${180 + k * 34}ms`; });
    now(null, it.note);
    await wait(me, 1450);
    return s;
  }
  async function repair(me, it) {
    let n = it.from;
    const { rows } = sheet('repair', it.file, it.lines.map((l) => l[1]), 0);
    it.lines.forEach(([k], x) => { rows[x].classList.add(k === '-' ? 'old' : k === '+' ? 'new' : 'same'); rows[x].firstChild.textContent = k === '-' ? '−' : k === '+' ? '+' : n; if (k !== '+') n++; });
    now(`Repairing ${it.file.split('/').pop()}`, 'In the copy with the changes made. Your repository stays as it is.');
    await wait(me, 620);
    rows.forEach((r) => r.classList.contains('old') && r.classList.add('gone'));
    await wait(me, 420);
    rows.filter((r) => r.classList.contains('new')).forEach((r, k) => { r.style.transitionDelay = `${k * 70}ms`; r.classList.add('in'); });
    await wait(me, 1300);
  }
  async function list(me, file, items, ms) {
    const { rows } = sheet('list', file, items.map(([a, b]) => { const c = el('code'); c.append(el('span', null, a)); if (b) c.append(el('em', null, b)); return c; }), 0);
    rows.forEach((r, k) => { r.style.animationDelay = `${k * 38}ms`; });
    await wait(me, ms);
  }
  function page(me, on) {
    const w = $('win');
    if (on && me.page && !me.frame) {
      const f = me.frame = el('iframe', 'own-page');
      f.setAttribute('sandbox', '');
      f.title = 'Your page';
      f.tabIndex = -1;
      me.loaded = new Promise((ok) => f.addEventListener('load', () => { f.classList.add('in'); ok(); }));
      f.src = `/api/jobs/${me.id}/page`;
      body().prepend(f);
      fit();
    }
    w.classList.toggle('has-page', !!me.frame);
    w.classList.toggle('front', !!(on && me.frame));
    if (on && me.frame) { [...body().querySelectorAll('.sheet')].forEach((o) => { o.classList.add('out'); setTimeout(() => o.remove(), 420); }); name(me.repo); }
    return !!(on && me.frame);
  }
  function fit() { const f = run && run.frame; if (f) { const k = body().clientWidth / 1200; f.style.transform = `scale(${k})`; f.style.height = body().clientHeight / k + 'px'; } }
  addEventListener('resize', fit);

  const SCENES = {
    async clone(me, d) {
      me.page = d.page;
      now(null, `${plural(d.total, 'file')} in ${me.repo}.`);
      if (page(me, true)) {
        $('win').classList.add('idle');
        await Promise.race([me.loaded, wait(me, 2500)]);
        $('win').classList.remove('idle');
        return wait(me, 1700);
      }
      await list(me, me.repo, d.files.slice(0, 16).map((f) => [f]), 1700);
    },
    async leaks(me, d) {
      page(me, false);
      const read = `every file${d.commits ? ` and ${plural(d.commits, 'commit')}` : ''}`;
      if (!d.items.length) { await list(me, 'every file', [['No keys found in your files' + (d.commits ? ' or git history' : ''), 'clear']], 200); now(null, `Checked ${read}. Nothing is exposed.`); return wait(me, 1300); }
      now(null, `Reading ${read}.`);
      for (const it of d.items.slice(0, 3)) await look(me, it);
      now(null, `${plural(d.total, 'key')} exposed.`);
    },
    async profile(me) {
      const det = me.detection || {}, top = (det.ranked || [])[0];
      now(null, det.stack ? `Built with ${det.stack}.` : '');
      if (!page(me, true) && top) await list(me, 'What gave it away', top.signals.slice(0, 8).map((s) => [s]), 1100);
      else await wait(me, 1100);
    },
    async map(me, d) {
      page(me, false);
      now(null, `${plural(d.ways_in, 'way')} into your project.`);
      for (const it of d.items.slice(0, 3)) await look(me, it);
      if (!d.items.length) { await list(me, 'every file', [['No weak spots found', 'clear']], 1200); }
      now(null, `${plural(d.total, 'weak spot')} found.`);
    },
    async harden(me, d) {
      page(me, false);
      for (const it of d.added.slice(0, 3)) await write(me, it);
      for (const it of d.edits.slice(0, 3)) await repair(me, it);
      now(TITLES.harden, `${plural(d.added_total, 'file')} added${d.edits_total ? `, ${d.edits_total} repaired in the edited copy` : ''}.`);
      await wait(me, 500);
    },
    async verify(me, d) {
      page(me, false);
      now(null, `Comparing ${plural(d.total, 'file')} with the originals.`);
      await list(me, 'Fingerprints, before and after', d.files.slice(0, 14).map(([f, h]) => [f, h]), 1500);
      now(null, `All ${plural(d.total, 'file')} match. Nothing of yours was changed.`);
      await wait(me, 700);
    },
    async package(me) {
      const r = me.job.result;
      now(null, `${(r.zip_bytes / 1024).toFixed(0)} KB, ready to download.`);
      if (!page(me, true)) await list(me, `${r.repo.split('/').pop()}-helperbot.zip`, r.added.slice(0, 14).map((a) => [a.path, 'new']), 900);
      $('win').classList.add('safe');
      await wait(me, 900);
    },
  };

  async function play(me) {
    const n = me.stages.length;
    for (let i = 0; i < n && !me.dead; i++) {
      const id = me.stages[i].id;
      turn(i, n);
      now(TITLES[id] || me.stages[i].label, BUSY[id]);
      if (id === 'clone') name('github.com/' + me.repo);
      $('win').classList.add('idle');
      // Wait for the server to finish this step.
      await until(me, () => (id === 'profile' ? me.job.status !== 'running' || me.at() > i : id === 'package' ? me.job.status === 'done' : me.live[id]));
      $('win').classList.remove('idle');
      if (me.dead) return;
      await SCENES[id](me, me.live[id]);
      if (me.dead) return;
      if (id === 'profile' && me.job.status === 'awaiting_profile') { me.onAsk(); await until(me, () => me.job.status !== 'awaiting_profile'); }
    }
    if (me.dead) return;
    turn(n - 1, n, true);
    now('Your copy is ready', $('now-sub').textContent.replace(', ready to download', ''));
    $('skip').classList.add('hidden');
    me.onDone(me.job);
  }
  const until = (me, ready) => new Promise((ok) => { me.check = () => { if (me.dead || ready()) { me.check = null; ok(); } }; me.check(); });

  $('skip').addEventListener('click', () => run && hurry(run));
  return {
    // h: { onAsk(detection), onDone(job) }
    start(id, repo, h) {
      this.stop();
      run = { id, repo, live: {}, waiting: new Set(), skip: false, dead: false, stages: null, job: {}, ...h };
      run.at = function () { return this.stages.findIndex((s) => s.id === this.job.stage); };
      body().replaceChildren();
      $('win').className = 'win idle';
      $('show').classList.remove('hidden');
      name('github.com/' + repo);
      now(TITLES.clone, 'Fetching a copy from GitHub.');
    },
    have: () => (run ? Object.keys(run.live).join(',') : ''),
    feed(j) {
      const me = run;
      if (!me || me.id !== j.id) return;
      Object.assign(me.live, j.live);
      if (j.detection) me.detection = j.detection;
      me.job = j;
      if (!me.stages) { me.stages = j.stages; build(j.stages); play(me).catch((e) => { console.error(e); if (!me.dead && me.job.status === 'done') { me.dead = true; me.onDone(me.job); } }); }
      if (j.status === 'done') { if (document.hidden) hurry(me); else $('skip').classList.toggle('hidden', me.skip || Prefs.calm()); }
      if (me.check) me.check();
    },
    stop() { if (run) { run.dead = true; hurry(run); if (run.check) run.check(); } run = null; $('skip').classList.add('hidden'); },
  };
})();

/* ---- the sliding highlight behind tabs and choices ----
   Its front edge sets off first and the back edge catches up, so it stretches towards where it is going. */
function slide(box, target, still) {
  let p = box.querySelector(':scope > .pill');
  if (!p) { p = el('i', 'pill'); p.setAttribute('aria-hidden', 'true'); box.prepend(p); still = true; }
  if (!target || !target.offsetWidth) return;
  const to = { left: target.offsetLeft, top: target.offsetTop };
  to.right = box.clientWidth - to.left - target.offsetWidth;
  to.bottom = box.clientHeight - to.top - target.offsetHeight;
  const was = p.at || to, lead = '.2s cubic-bezier(.3,.7,.2,1)', trail = '.42s cubic-bezier(.3,1.35,.5,1) .07s';
  const x = to.left >= was.left, y = to.top >= was.top;
  p.style.transition = still || Prefs.calm() ? 'none' : `right ${x ? lead : trail}, left ${x ? trail : lead}, bottom ${y ? lead : trail}, top ${y ? trail : lead}`;
  for (const k in to) p.style[k] = to[k] + 'px';
  p.at = to;
}
const resized = new ResizeObserver((es) => es.forEach((e) => slide(e.target, e.target.pillTarget && e.target.pillTarget(), true)));
// find() returns the item the highlight belongs behind.
function pill(box, find) { box.pillTarget = find; slide(box, find(), true); resized.observe(box); }
