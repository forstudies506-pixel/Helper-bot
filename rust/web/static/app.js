'use strict';
const $ = (id) => document.getElementById(id);

const form = $('form'), urlInput = $('url'), go = $('go');
const runSec = $('run'), resultSec = $('result');

const APP = { on: false }; // filled in when this page is the app on someone's own computer (see own.js)
const GONE = () => (APP.on ? 'Helper Bot isn’t answering. If it was closed, open it again from its icon.' : 'The connection was lost. Check your internet and try again.');
// One place that talks to the server, so every failure is said in words that help.
async function api(path, body, method) {
  // Scans in this browser answer for themselves (github.js).
  if (path.startsWith('/api/jobs/own-')) return Mine.answer(path, body);
  let r;
  try { r = await fetch(path, body === undefined && !method ? undefined : { method: method || 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body || {}) }); } catch { throw new Error(GONE()); }
  const v = await r.json().catch(() => null);
  if (!r.ok) throw Object.assign(new Error((v && v.error) || (r.status >= 500 ? 'Helper Bot had a problem just now. Try again in a minute.' : 'That didn’t work. Load the page again and try once more.')), { status: r.status });
  return v;
}

// Set for one scan, when the visitor chose our server over their own browser.
let onServer = false;
form.addEventListener('submit', async (e) => {
  e.preventDefault();
  const url = urlInput.value.trim(), far = onServer;
  onServer = false;
  Mine.stop();
  runSec.classList.remove('hidden');
  resultSec.classList.add('hidden');
  Show.stop();
  polling = '';
  hideProfileConfirm();
  $('show').classList.add('hidden');
  $('run-error').classList.add('hidden');
  $('run-meta').textContent = '';
  if (!url) { $('run-repo').textContent = ''; showError(APP.on ? 'Paste a GitHub link first, or choose a folder.' : 'Paste the link of your GitHub project first.'); return urlInput.focus(); }
  go.disabled = true;
  $('run-repo').textContent = 'Starting…';
  const near = () => runSec.scrollIntoView({ behavior: Prefs.calm() ? 'auto' : 'smooth', block: 'center' });
  near();
  try {
    const link = APP.on ? null : readLink(url);
    if (!APP.on && !link) throw new Error(wrongLink(url));
    const data = !APP.on && !far && Mine.can() ? Mine.start(link) : await api('/api/jobs', { url, ...(APP.on && Git.token ? { token: Git.token } : {}) });
    watch(data.id, data.repo);
    go.disabled = false; // someone who picked the wrong project can start another one
    near();
  } catch (err) {
    $('run-repo').textContent = '';
    showError(err.message);
    go.disabled = false;
  }
});

// `again` is what to try once more, when trying again can help. `kind` says what else could.
function showError(msg, again, kind) {
  const e = $('run-error'), also = (t, run) => { const b = el('button', 'linkish', t); b.type = 'button'; b.onclick = run; e.append(' ', b); };
  e.replaceChildren(msg);
  if (Git.ready && (['missing', 'limit', 'signin'].includes(kind) || (APP.on && /private/.test(msg)))) { if (Git.me && kind === 'missing') { const a = el('a', null, 'Choose what it may see'); a.href = Git.give(); a.target = '_blank'; a.rel = 'noopener'; e.append(' ', a); } else if (!Git.me || kind === 'signin') also('Connect GitHub', () => connectGit(again)); }
  if (!APP.on && ['limit', 'broke', 'offline'].includes(kind)) also('Use our server instead', () => { onServer = true; form.requestSubmit(); });
  if (/\bThe app\b|\bthe app\b/.test(msg) && !APP.on) { const a = el('a', null, 'Get the app'); a.href = '#app'; e.append(' ', a); }
  if (again) { const b = el('button', 'linkish', 'Try again'); b.type = 'button'; b.onclick = again; e.append(' ', b); }
  e.classList.remove('hidden');
}

// Start watching a scan, new or picked up again after a reload.
function watch(id, repo, saved) {
  $('run-repo').textContent = repo;
  Screen.set({ job: id, repo });
  Show.start(id, repo, {
    async onAsk() {
      const det = this.detection || {}, host = Prefs.get('host') === 'detect' ? det.host : Prefs.get('host');
      if (Prefs.get('confirm') === 'auto' && det.confident) { try { await chooseProfile(id, det.detected, host); poll(id); } catch (e) { showError(e.message); go.disabled = false; } return; }
      renderProfileConfirm(id, { ...det, host });
      notifyDone('One question first', 'What kind of project is this?');
    },
    // The results are saved first, then the download, which can be large: whoever reloads right away still has the results.
    onDone(j) { hideProfileConfirm(); $('show').classList.add('hidden'); const kept = renderResult(j, saved); if (j.files && Prefs.get('keep')) kept.catch(() => {}).then(() => Saved.files.put(j.files)).catch(() => {}); go.disabled = false; if (!saved) resultSec.scrollIntoView({ behavior: Prefs.calm() ? 'auto' : 'smooth', block: 'start' }); },
  });
  poll(id);
}

let polling = '', missed = 0;
async function poll(id) {
  polling = id;
  const retry = () => form.requestSubmit();
  try {
    const j = await api(`/api/jobs/${id}?have=${Show.have()}`);
    if (polling !== id) return;
    missed = 0;
    if (j.status === 'error') { Show.stop(); $('show').classList.add('hidden'); Screen.set(null); go.disabled = false; return showError(j.error || 'Something went wrong.', retry, j.kind); }
    Show.feed(j);
    // When the project type needs confirming, the answer starts this again.
    if (j.status === 'running') setTimeout(() => polling === id && poll(id), 500);
  } catch (err) {
    if (polling !== id) return;
    // A short break in the connection isn't the end: the work goes on without us.
    if (err.status !== 404 && ++missed < 8) return setTimeout(() => polling === id && poll(id), 400 * missed);
    missed = 0;
    Show.stop();
    $('show').classList.add('hidden');
    go.disabled = false;
    showError(err.status === 404 ? 'This scan is no longer on the server. Start it again.' : err.message, retry);
  }
}

// What is on screen, so a reload brings it straight back. Forgotten when the tab closes.
const Screen = {
  set(v) { try { if (v) sessionStorage.setItem('helperbot-screen', JSON.stringify(v)); else sessionStorage.removeItem('helperbot-screen'); } catch { /* not remembered */ } },
  async restore() {
    let v = null;
    try { v = JSON.parse(sessionStorage.getItem('helperbot-screen')); } catch { /* nothing to bring back */ }
    if (!v || typeof v.repo !== 'string') return;
    const j = v.job && !Mine.is(v.job) ? await fetch(`/api/jobs/${encodeURIComponent(v.job)}?have=clone,leaks,map,harden,verify`).then((r) => (r.ok ? r.json() : null)).catch(() => null) : null;
    const rec = (await Saved.all().catch(() => [])).find((r) => r.repo === v.repo);
    if (j && (j.status === 'running' || j.status === 'awaiting_profile')) { urlInput.value = APP.on ? '' : 'https://github.com/' + v.repo; runSec.classList.remove('hidden'); return watch(v.job, v.repo); }
    if (j && j.status === 'done') return renderResult(j, (rec && (await Saved.full(rec))) || undefined);
    if (rec && rec.full) return openSaved(rec, true);
    if (Mine.is(v.job)) urlInput.value = 'https://github.com/' + v.repo;
    Screen.set(null);
  },
};

async function chooseProfile(id, profile, host) {
  await api('/api/jobs/' + id + '/profile', { profile, host });
}

let _profileShownFor = null;
function hideProfileConfirm() {
  const box = $('profile-confirm');
  box.classList.add('hidden');
  $('show').classList.remove('asking');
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
  const chosenLabel = (opts.find((o) => o.slug === chosen) || {}).label || 'General project';
  const top = (det.ranked || [])[0];
  head.append(el('h3', 'pc-title', (confident ? '' : 'Best guess: ') + chosenLabel));
  if (det.stack) head.append(el('p', 'pc-stack', `Built with ${det.stack}` + (det.hosting && det.hosting.length ? `. Runs on ${det.hosting.join(', ')}.` : '.')));
  head.append(el('p', 'pc-sub', (top ? `Why: ${top.signals.join('; ')}. ` : '') + (confident ? 'Not right? Pick another.' : 'Please check: pick the closest type.')));
  box.append(head);

  // The likely ones first; the rest one click away.
  const grid = el('div', 'pc-grid'), likely = (det.ranked || []).slice(0, 3).map((r) => r.archetype);
  if (!likely.includes(chosen)) likely.unshift(chosen);
  const sorted = [...opts].sort((a, b) => (likely.indexOf(a.slug) + 99) % 99 - (likely.indexOf(b.slug) + 99) % 99);
  sorted.forEach((o) => {
    const card = el('button', 'pc-opt glass' + (likely.includes(o.slug) ? '' : ' more'));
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
  const more = el('button', 'linkish', 'Something else');
  more.type = 'button';
  more.addEventListener('click', () => { grid.classList.add('all'); more.remove(); });
  box.append(more);

  const where = el('fieldset', 'pc-host');
  where.append(el('legend', null, 'Where does it run?'));
  [['managed', 'A hosting service', 'Vercel, Netlify, Render and similar'], ['own', 'My own server', 'adds firewall and nginx files'], ['unknown', 'Not sure, or nowhere yet', '']].forEach(([v, t, sub]) => {
    const l = el('label'), r = el('input');
    r.type = 'radio'; r.name = 'pc-host'; r.value = v; r.checked = v === (det.host || 'unknown');
    const s = el('span', null, t);
    if (sub) s.append(el('span', 'pc-host-sub', ` (${sub})`));
    l.append(r, s);
    where.append(l);
  });
  box.append(where);

  const btn = el('button', 'pc-go glass', 'Yes, go on');
  btn.type = 'button';
  btn.addEventListener('click', async () => {
    const sel = grid.querySelector('.pc-opt.sel');
    const slug = sel ? sel.dataset.slug : chosen;
    btn.disabled = true;
    btn.textContent = 'Starting…';
    $('run-error').classList.add('hidden');
    try {
      await chooseProfile(id, slug, (where.querySelector('input:checked') || {}).value);
      hideProfileConfirm();
      poll(id);
    } catch (err) {
      btn.disabled = false;
      btn.textContent = 'Yes, go on';
      showError(err.message);
    }
  });
  box.append(btn);
  box.classList.remove('hidden');
  $('show').classList.add('asking');
  runSec.scrollIntoView({ behavior: Prefs.calm() ? 'auto' : 'smooth', block: 'nearest' });
}

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text != null) e.textContent = text;
  return e;
}

// `saved` is the record of an earlier scan when its results are opened again from Projects.
function renderResult(j, saved) {
  const d = j.result;
  $('from-saved').classList.toggle('hidden', !saved);
  if (saved) {
    const again = el('button', 'linkish', 'Scan again');
    again.type = 'button';
    again.onclick = () => startScan(saved.url);
    $('from-saved').replaceChildren(`Your saved results for ${saved.repo} from ${new Date(saved.at).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' })}. `, again);
  } else notifyDone('Your results are ready', `${d.repo}: ${d.scores.before} out of 100.`);
  $('run-meta').textContent = [d.ref, d.commit].filter(Boolean).join(', ');
  resultSec.classList.remove('hidden');
  resultSec.classList.remove('all');

  renderScore(d);
  renderGet(j, d);
  renderNext(d);
  arrange();
  renderCompare(d);
  Real.draw(j, d);
  renderLeaks(d);
  renderGates(d);
  renderSecond(d);
  const kept = openDesk(j, d, saved);

  $('added-n').textContent = d.added.length;
  $('added').replaceChildren(...d.added.map((a) => { const li = el('li'); li.append(el('div', 'p', a.path), el('div', 't', a.title)); return li; }));
  const steps = d.added.flatMap((a) => a.switch_on || []);
  $('switch').classList.toggle('hidden', !steps.length);
  $('switch-steps').replaceChildren(...steps.map((s) => { const li = el('li'); li.append(frag(s)); return li; }));
  $('added-notes').replaceChildren(...(d.notes || []).map((n) => el('p', null, n)));

  // Findings in tests, docs and examples: worth a glance, but not holes in the running app.
  const side = d.aside || { total: 0, kinds: [] };
  $('fold-aside').classList.toggle('hidden', !side.total);
  $('aside-n').textContent = side.total;
  $('aside-list').replaceChildren(...side.kinds.map((k) => el('li', null, `${k.count} × ${k.title}: ${k.where.join(', ')}${k.count > k.where.length ? '…' : ''}`)));
  $('report').textContent = d.report_md || '';
  document.querySelectorAll('.folds>details').forEach((x) => { x.open = Prefs.get('details'); });
  resultSec.scrollIntoView({ behavior: Prefs.calm() ? 'auto' : 'smooth', block: 'start' });
  return kept;
}

// The one thing to do next: take the repaired copy, or put the repairs into the folder they came from.
function renderGet(j, d) {
  const ap = d.applied || { files: [], connected: [], settings: [] }, whole = !!j.download_applied, dl = $('download'), plain = $('download-plain'), put = $('put');
  const own = APP.on && !!d.folder && !!j.id && ap.files.length + d.added.length > 0;
  dl.classList.toggle('hidden', !j.download);
  dl.classList.toggle('second-best', own);
  dl.textContent = (whole ? 'Download the repaired copy' : 'Download with the added files') + (d.zip_bytes ? ` (zip, ${size(d.zip_bytes)})` : '');
  const names = j.names || ['', ''];
  if (j.download) { dl.href = whole ? j.download_applied : j.download; dl.setAttribute('download', names[whole ? 1 : 0]); }
  dl.onclick = () => logWork('Downloaded the repaired copy');
  plain.classList.toggle('hidden', !(j.download && whole) || own);
  if (j.download) { plain.href = j.download; plain.setAttribute('download', names[0]); }
  renderSend(j, d, own);
  plain.onclick = () => logWork('Downloaded only the added files');
  put.classList.toggle('hidden', !own);
  put.disabled = false;
  put.textContent = ap.files.length ? 'Put the repairs into my folder' : `Put the added ${d.added.length === 1 ? 'file' : 'files'} into my folder`;
  const set = ap.settings.length ? `Before you start it, set ${ap.settings.join(', ')}.` : '';
  const note = $('get-note');
  note.textContent = j.download || own ? set : 'The download is gone. Scan the project again to get it.';
  put.onclick = async () => {
    put.disabled = true;
    try {
      const r = await api(`/api/jobs/${j.id}/put`, {});
      logWork('Put the repairs into the folder');
      const back = button('Take them out again', 'linkish', async () => {
        back.disabled = true;
        try { const u = await api('/api/app/undo', { id: r.id }); logWork('Took the repairs out of the folder'); note.textContent = taken(u); put.disabled = false; } catch (e) { back.disabled = false; note.append(' ' + e.message); }
      });
      note.replaceChildren(`Done: ${plural(r.changed, 'file')} changed and ${r.added} added in ${r.folder}. ${set} `, back);
    } catch (e) { note.textContent = e.message; put.disabled = false; }
  };
}
// The same repairs as a pull request on GitHub: a suggestion that only counts once its owner accepts it there.
function renderSend(j, d, own) {
  const b = $('send'), note = $('get-note'), f = j.files, here = /^https:\/\/github\.com\//.test(d.url || ''), some = d.added.length + ((d.applied || {}).files || []).length > 0;
  // Someone else's project can't be written to. Before connecting, we can't know whose it is.
  const can = Git.ready && here && some && !own && (f ? f.base.mine || !Git.me : APP.on && !!j.id);
  b.classList.toggle('hidden', !can);
  $('download').classList.toggle('second-best', can || own);
  if (!can) return;
  b.disabled = false;
  b.textContent = 'Send the repairs to GitHub';
  const fail = (e) => {
    b.disabled = false;
    note.replaceChildren(e.message, ' ');
    if (e.access) { const a = el('a', null, 'Give it access'); a.href = Git.give(); a.target = '_blank'; a.rel = 'noopener'; note.append(a, ', then try again.'); }
  };
  const go = async () => {
    b.disabled = true;
    note.textContent = 'Sending…';
    try {
      const all = f || { repo: d.repo, ...(await api(`/api/jobs/${j.id}/changes`)) };
      const r = await Git.send({ ...all, about: pullText(d) });
      logWork(`Sent the repairs to GitHub as pull request #${r.number}`);
      const a = el('a', null, `Look at it on GitHub`);
      a.href = r.url; a.target = '_blank'; a.rel = 'noopener noreferrer';
      note.replaceChildren(`Done. The repairs are waiting for you as pull request #${r.number}. `, a, ` and accept it there if you like it.${r.left.length ? ` ${plural(r.left.length, 'file')} that would run on GitHub itself could not be sent: ${r.left.join(', ')}. You find ${r.left.length === 1 ? 'it' : 'them'} in the download.` : ''}`);
    } catch (e) { fail(e); }
  };
  b.onclick = () => {
    if (!Git.me) return connectGit(go);
    const yes = button('Yes, send them', 'linkish', go), no = button('Not now', 'linkish quiet', () => renderGet(j, d));
    note.replaceChildren(`This makes a new branch and a pull request in ${d.repo}. Your project only changes when you accept it there. `, yes, ' ', no);
  };
}
const pullText = (d) => {
  const ap = d.applied || { files: [], settings: [] };
  return [`Made with [Helper Bot](https://github.com/forstudies506-pixel/Helper-bot), a free security check.`, `Score: **${d.scores.before}** out of 100 before, **${d.compare ? d.compare.safety.after : d.scores.before}** with these changes.`,
    ap.files.length ? `### Changed\n${ap.files.map((x) => `- \`${typeof x === 'string' ? x : x.file || x.path}\``).join('\n')}` : '', d.added.length ? `### Added\n${d.added.map((a) => `- \`${a.path}\`: ${a.title}`).join('\n')}` : '',
    ap.settings && ap.settings.length ? `### Before you start it\nSet these where your project runs: ${ap.settings.map((s) => `\`${s}\``).join(', ')}` : '', 'Please try it out before you accept it.'].filter(Boolean).join('\n\n');
};

// The results as they were before the steps: the buttons stand beside the score.
function arrange() {
  const steps = Prefs.get('order') !== 'score', home = steps ? $('next-get') : document.querySelector('.climb');
  home.append($('download').parentElement, $('get-note'));
  document.querySelector('.next').classList.toggle('hidden', !steps);
}

// Three steps at most, in the order that matters. Everything else on the page is there to look up.
function renderNext(d) {
  const keys = (d.leaks || []).filter((l) => l.kind === 'key' && matters(l)), people = (d.leaks || []).filter((l) => l.kind === 'data' && matters(l)), ap = d.applied || { files: [] };
  const left = (d.issues || []).filter((i) => !i.solved && !i.rotate && i.cwe !== 'CWE-359').length, changed = ap.files.length + d.added.length;
  const step = (id, on, title, why, to) => { const li = $(id); li.classList.toggle('hidden', !on); if (!on) return; li.querySelector('.next-t').textContent = title; li.querySelector('.next-why').textContent = why; if (to) li.querySelector('.linkish').onclick = () => $(to).scrollIntoView({ behavior: Prefs.calm() ? 'auto' : 'smooth', block: 'start' }); };
  const n = keys.length, m = people.length;
  step('next-keys', n + m, n ? `Replace ${n === 1 ? 'the exposed key' : `the ${n} exposed keys`}` : `Take out the personal data`,
    n ? `Anyone who opens your project can copy ${n === 1 ? 'it' : 'them'}. Get ${n === 1 ? 'a new one' : 'new ones'} where ${n === 1 ? 'it was' : 'they were'} issued. Deleting ${n === 1 ? 'it' : 'them'} here isn’t enough.${m ? ` There is also personal data in ${plural(m, 'file')}.` : ''}` : `${plural(m, 'file')} with personal data can be opened by anyone who sees your project.`, 'leaks-h');
  step('next-get', changed, 'Take the repaired copy', `${ap.files.length ? `${plural(ap.files.length, 'file')} repaired and ` : ''}${plural(d.added.length, 'file')} added. We checked that everything still works. Your own project is unchanged until you use it.`);
  step('next-todo', left, `Decide on ${left === 1 ? 'the last one' : `the ${left} that are left`}`, 'These need you, because only you know how your project should work. Each one says what to do.', 'todo-h');
  $('next-none').classList.toggle('hidden', !!(n + m + changed + left));
}
// An invented key in a test, or one that visitors are meant to have, needs no hurry.
const matters = (l) => l.kind !== 'public' && !l.likely_fake && !l.sample_only && l.severity !== 'low';

const taken = (u) => (u.kept.length ? `Your folder is back as it was, except ${u.kept.join(', ')}: you edited ${u.kept.length === 1 ? 'it' : 'them'} since, so ${u.kept.length === 1 ? 'it was' : 'they were'} left alone. The old ${u.kept.length === 1 ? 'version is' : 'versions are'} in ${u.backup}.` : 'Your folder is back as it was.');

/* ---- the real test: only in the app, because it runs the project's own code ---- */
const Real = {
  turn: 0,
  draw(j, d) {
    this.turn++;
    const box = $('try'), t = j.trial || {}, tried = !!(d.compare && d.compare.trial), edits = ((d.applied || {}).files || []).length;
    $('try-steps').replaceChildren();
    $('try-error').classList.add('hidden');
    box.classList.toggle('hidden', !APP.on || !j.id || !edits);
    if (box.classList.contains('hidden')) return;
    $('try-text').textContent = d.folder
      ? 'This runs your app and its own tests twice in a temporary folder: once as it was, once repaired. What it needs is installed there first. Your folder isn’t touched.'
      : 'This runs the project and its own tests twice in a temporary folder: once as it was, once repaired. What it needs is installed there first. Its code really runs on this computer, so only do this with a project you trust.';
    $('try-go').textContent = tried ? 'Test it again' : 'Run the test';
    $('try-go').onclick = async () => { try { await api(`/api/jobs/${j.id}/try`, {}); this.follow(j.id); } catch (e) { this.fail(e.message); } };
    $('try-stop').onclick = () => { $('try-stop').disabled = true; api(`/api/jobs/${j.id}/stop`, {}).catch(() => {}); };
    if (t.state === 'running') this.follow(j.id); else this.busy(false);
    if (t.state === 'error') this.fail(t.error);
  },
  busy(on) { $('try-go').classList.toggle('hidden', on); $('try-stop').classList.toggle('hidden', !on); $('try-stop').disabled = false; $('try').classList.toggle('on', on); },
  fail(text) { this.busy(false); $('try-error').textContent = text; $('try-error').classList.remove('hidden'); },
  async follow(id) {
    const mine = ++this.turn;
    this.busy(true);
    $('try-error').classList.add('hidden');
    $('try-steps').replaceChildren();
    for (let missed = 0; mine === this.turn;) {
      let j = null;
      try { j = await api(`/api/jobs/${id}?have=clone,leaks,map,harden,verify`); missed = 0; } catch (e) { if (++missed > 6) return this.fail(e.message); }
      if (mine !== this.turn) return;
      if (j) {
        const list = $('try-steps'), steps = (j.trial || {}).steps || [];
        steps.slice(list.children.length).forEach((s) => list.append(el('li', null, s.replace(/`/g, ''))));
        if (!j.trial || j.trial.state !== 'running') {
          if (j.trial && j.trial.state === 'done') {
            notifyDone('The test is finished', j.repo);
            renderScore(j.result); renderGet(j, j.result); renderCompare(j.result);
            if (desk && desk.jobId === id) { desk.rec.result = j.result; desk.result.compare = j.result.compare; desk.result.issues = j.result.issues; const now = new Map(j.result.issues.map((i) => [i.id, i.solved])); desk.rec.issues.forEach((i) => { i.solved = !!now.get(i.id); }); renderTodo(); logWork('Ran the app and its tests, before and after'); }
            $('compare').scrollIntoView({ behavior: Prefs.calm() ? 'auto' : 'smooth', block: 'start' });
          }
          $('try-go').textContent = 'Test it again';
          return j.trial && j.trial.state === 'error' ? this.fail(j.trial.error) : this.busy(false);
        }
      }
      await new Promise((ok) => setTimeout(ok, 500));
    }
  },
};

// Said only when it adds something: most findings are simply likely.
function sureTag(f) {
  const t = { confirmed: 'Confirmed', check: 'Check by hand' }[f.sure] || (f.why ? 'Likely' : '');
  return t ? el('span', 'tag sure-' + (f.sure || 'likely'), t) : null;
}

// The way a visitor's value takes to the dangerous line.
function routeList(route) {
  const ol = el('ol', 'route');
  route.forEach((s) => { const li = el('li'); li.append(el('code', null, where(s)), ' ' + s.what); ol.append(li); });
  return ol;
}

/* Results from before this list existed don't have one. */
function renderGates(d) {
  const all = d.gates || [], c = d.coverage;
  $('gates').classList.toggle('hidden', !all.length);
  if (!all.length) return;
  $('gates-n').textContent = all.length;
  $('gate-list').replaceChildren(...all.map((g) => {
    const li = el('li', g.state), t = el('div');
    t.append(el('b', null, g.name), el('p', null, g.what));
    if (g.state !== 'passed') t.firstChild.append(el('span', 'gate-open', 'not complete'));
    li.append(t);
    return li;
  }));
  const box = el('div', 'cover'), ul = el('ul');
  box.append(el('p', null, `${c.keys.toLocaleString()} of ${plural(c.files, 'file')} read.${c.not.length ? ' The others:' : ''}`));
  c.not.forEach((n) => { const li = el('li', null, `${n.count.toLocaleString()} ${n.why}. For example `); n.some.forEach((f, i) => li.append(i ? ', ' : '', el('code', null, f))); ul.append(li); });
  if (c.not.length) box.append(ul);
  $('cover').replaceChildren(box);
}

function renderSecond(d) {
  const s = d.second_look;
  const any = s && s.confirmed + s.likely + s.check + s.cleared;
  $('second').classList.toggle('hidden', !any);
  if (!any) return;
  const kinds = [['confirmed', 'confirmed'], ['likely', 'likely'], ['check', 'to check by hand'], ['cleared', 'ruled out']];
  $('second-bar').replaceChildren(...kinds.filter(([k]) => s[k]).map(([k]) => { const i = el('i', 'sure-' + k); i.style.flexGrow = s[k]; return i; }));
  $('second-key').replaceChildren(...kinds.filter(([k]) => s[k]).map(([k, t]) => { const li = el('li', 'sure-' + k); li.append(el('b', null, s[k]), ' ' + t); return li; }));
  const more = [];
  if (s.cleared) {
    const box = el('details', 'aside'), ul = el('ul');
    box.append(el('summary', null, `Why ${plural(s.cleared, 'alarm was', 'alarms were')} ruled out`), ul);
    s.ruled_out.forEach((f) => { const li = el('li'); li.append(f.title + ' ', el('code', null, where(f)), ' ' + f.why); ul.append(li); });
    if (s.cleared > s.ruled_out.length) ul.append(el('li', null, `and ${s.cleared - s.ruled_out.length} more in the full report`));
    more.push(box);
  }
  if (s.blind && s.blind.length) {
    const box = el('details', 'aside'), ul = el('ul');
    box.append(el('summary', null, 'Where something could still hide'), ul);
    s.blind.forEach((t) => ul.append(el('li', null, t)));
    s.by_hand.forEach((f) => { const li = el('li'); li.append(el('code', null, where(f)), ' ' + f.what); ul.append(li); });
    more.push(box);
  }
  $('second-more').replaceChildren(...more);
}

function band(s) {
  return s < 40 ? ['var(--crit)', 'At risk'] : s < 70 ? ['var(--high)', 'Needs work'] : ['var(--sage-deep)', 'Solid'];
}
function countUp(elm, to, ms) {
  if (Prefs.calm()) { elm.textContent = to; return; }
  const start = performance.now(), from = parseInt(elm.textContent) || 0;
  (function tick(t) {
    const p = Math.min(1, (t - start) / ms);
    elm.textContent = Math.round(from + (to - from) * p);
    if (p < 1) requestAnimationFrame(tick);
  })(performance.now());
}

// The score now, and how far the repaired copy gets.
function renderScore(d) {
  const sc = d.scores, C = 2 * Math.PI * 86, [col, word] = band(sc.before), after = Math.max(sc.before, d.compare ? d.compare.safety.after : sc.before);
  const arc = (id, v) => { const a = $(id); a.style.transition = Prefs.calm() ? 'none' : ''; a.setAttribute('stroke-dashoffset', C); requestAnimationFrame(() => a.setAttribute('stroke-dashoffset', C * (1 - v / 100))); };
  $('arc').setAttribute('stroke', col);
  arc('arc', sc.before);
  arc('arc2', after);
  countUp($('scoreNum'), sc.before, 1000);
  const vt = $('vtag'); vt.textContent = word; vt.style.background = col;
  const [was, left] = d.compare ? d.compare.safety.problems : [d.total, d.total];
  const keys = (d.leaks || []).filter((l) => l.kind === 'key' && matters(l)).length;
  $('verdict').textContent = !was ? 'No open problems found' : after > sc.before ? `${sc.before} today, ${after} after the repairs` : keys ? `${plural(keys, 'key is', 'keys are')} out in the open` : `${plural(was, 'problem needs', 'problems need')} you`;
  $('verdict-sub').textContent = `${plural(d.files_checked, 'file')} checked. ` + (!was ? 'No scan finds everything, so scan again after big changes.'
    : left < was ? `${was - left} of ${plural(was, 'problem')} ${was - left === 1 ? 'is' : 'are'} repaired in the copy.${left ? ` The ${left === 1 ? 'one' : left} left ${left === 1 ? 'needs' : 'need'} you.${after === sc.before ? ` The score stays at ${after} until the most serious one is fixed.` : ''}` : ''}`
      : `${plural(was, 'problem')} found. ${was === 1 ? 'It needs' : 'They need'} a decision from you, so nothing was changed by itself.`);
}

// How safe and how fast, before and now. Older saved results don't have the numbers for it.
let compared = null;
function renderCompare(d = compared) {
  compared = d;
  const on = Boolean(d && d.compare) && Prefs.get('graphs');
  $('compare').classList.toggle('hidden', !on);
  if (on) drawCompare($('compare-body'), d.compare, { site: true, own: APP.on, calm: Prefs.calm() });
}
$('compare-hide').addEventListener('click', () => {
  Prefs.set('graphs', false);
  renderCompare();
  undoBar('Graphs hidden. You can bring them back in Settings.', () => { Prefs.set('graphs', true); renderCompare(); });
});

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

/* ---- glass: click a control → opaque orange ---- */
document.addEventListener('click', (e) => {
  const g = e.target.closest('.glass');
  if (!g || g.tagName === 'INPUT') return;
  g.classList.add('lit');
});

/* ---- subtle cursor light-pool over the grid (no canvas, idle = zero cost) ---- */
(function () {
  const glow = document.getElementById('glow');
  if (!glow || Prefs.calm()) return;
  let tx = innerWidth / 2, ty = innerHeight * 0.38, cx = tx, cy = ty, raf = 0, shown = false;
  function loop() {
    cx += (tx - cx) * 0.12; cy += (ty - cy) * 0.12;
    glow.style.transform = `translate3d(${cx.toFixed(1)}px,${cy.toFixed(1)}px,0)`;
    if (Math.abs(tx - cx) > 0.4 || Math.abs(ty - cy) > 0.4) raf = requestAnimationFrame(loop);
    else raf = 0;
  }
  addEventListener('pointermove', (e) => {
    tx = e.clientX; ty = e.clientY;
    if (!shown) { shown = true; cx = tx; cy = ty; glow.classList.add('on'); }
    if (!raf) raf = requestAnimationFrame(loop);
  }, { passive: true });
  addEventListener('pointerleave', () => { glow.classList.remove('on'); });
})();

/* ---- exposed keys and data ---- */
function where(p) { return (p.file || 'project') + (p.line ? ':' + p.line : ''); }
function plural(n, one, many) { return n + ' ' + (n === 1 ? one : many || one + 's'); }

// Show the first few of a long list, with a button for the rest.
function shortList(ul, more, items, n, draw) {
  const show = (all) => {
    ul.replaceChildren(...(all ? items : items.slice(0, n)).map(draw));
    more.classList.toggle('hidden', all || items.length <= n);
    more.textContent = 'Show all ' + items.length;
  };
  more.onclick = () => show(true);
  show(false);
}

function renderLeaks(d) {
  const leaks = d.leaks || [], h = d.history || {};
  // An invented key in a test isn't worth counting, and neither is a key that visitors are meant to have.
  const first = leaks.filter(matters), rest = leaks.filter((l) => !matters(l));
  $('leaks-n').textContent = first.length || '';
  const looked = h.why ? `Checked every file. ${h.why}` : h.total && !h.complete ? `Checked every file and ${h.commits.toLocaleString()} of ${h.total.toLocaleString()} older versions.` : h.commits
    ? `Checked every file and ${plural(h.commits, 'commit')} on ${h.branches > 1 ? `${h.branches} branches` : 'this branch'}${h.complete ? '' : ' (older history was not read)'}.`
    : 'Checked every file. The git history was too large to read.';
  const real = leaks.filter((l) => l.kind !== 'public');
  const keys = real.some((l) => l.kind !== 'data'), data = real.some((l) => l.kind === 'data');
  $('leaks-sub').textContent = [looked,
    first.length ? '' : 'Nothing that looks real. An unusual key could still slip through.',
    keys ? 'Replace each key where it was issued first: deleting it here does not undo the leak. Keys are masked and were never tried.' : '',
    data ? 'Personal data was only counted, not copied. We can’t tell real people from invented ones.' : '',
  ].filter(Boolean).join(' ');
  // Not everything could be read: say how the rest can be.
  if ((h.total || h.why) && h.complete === false && Mine.can() && !APP.on) $('leaks-sub').append(' ', Git.ready && !Git.me ? button('Connect GitHub to read them all', 'linkish', () => connectGit(() => startScan(d.url))) : Git.me ? '' : button('Read them all on our server', 'linkish', () => { onServer = true; startScan(d.url); }));
  const draw = (l) => {
    const li = el('li', l.severity);
    const cap = el('div', 'cap');
    cap.append(el('span', 'sev', l.severity), el('span', 'ttl', l.name));
    const tag = (t) => cap.append(el('span', 'tag', t));
    tag(l.in_files ? 'In your files' : 'Only in git history');
    if (l.hidden) tag('Hidden');
    if (l.kind === 'public') tag('Meant to be public');
    else if (l.likely_fake) tag('Probably not a real key');
    else if (l.sample_only) tag('Test or docs, may be fake');
    li.append(cap, el(l.kind === 'data' ? 'div' : 'code', l.kind === 'data' ? 'held' : 'mask', l.preview));
    const p = l.places[0], extra = l.place_count - 1;
    li.append(el('div', 'where', where(p) + (p.commit ? ` · commit ${p.commit}, ${p.date}` : '') + (p.branch ? ` · branch ${p.branch}` : '') + (extra > 0 ? ` · and ${plural(extra, 'other place')}` : '')));
    const how = el('div', 'how', (l.hidden ? `It was ${l.hidden}. ` : '') + l.revoke + ' ');
    if (/^https:\/\//.test(l.revoke_url)) {
      const a = el('a', null, l.kind === 'public' ? 'Open the page to limit it' : 'Open the page to replace it');
      a.href = l.revoke_url; a.target = '_blank'; a.rel = 'noopener noreferrer';
      how.append(a);
    }
    li.append(how);
    return li;
  };
  shortList($('leaks-list'), $('leaks-more'), first, 6, draw);
  const more = $('leaks-rest');
  more.classList.toggle('hidden', !rest.length);
  more.querySelector('summary').textContent = `${rest.length} more that ${rest.length === 1 ? 'is' : 'are'} probably harmless: test values, examples and public keys`;
  more.querySelector('ul').replaceChildren(...rest.map(draw));
  // Data that anyone can reach without a key has its own place in the list of problems.
  const open = (d.issues || []).filter((i) => i.open && !i.solved);
  $('leaks-open').classList.toggle('hidden', !open.length);
  $('leaks-open').textContent = open.length ? `Open without any key: ${open.slice(0, 4).map((i) => `${i.title} (#${i.n})`).join('; ')}${open.length > 4 ? `; and ${open.length - 4} more` : ''}.` : '';
  renderClean(d, real);
}

// Deleting a file leaves it in every older version. These are the steps to take it out of those too.
function renderClean(d, real) {
  const box = $('leaks-clean');
  // A name that the command line could read as something else stays out of the commands.
  const files = [...new Set(real.filter((l) => !l.likely_fake && !l.sample_only).flatMap((l) => l.places.filter((p) => l.kind === 'data' || (/(^|\/)\.env(\.[\w.]+)?$/.test(p.file) && !/example|sample|template|dist$/.test(p.file))).map((p) => p.file.split(': ')[0])))].filter((f) => /^[\w./ @+-]+$/.test(f) && !f.startsWith('-'));
  box.classList.toggle('hidden', !files.length || !(d.history && d.history.commits));
  const url = /^https:\/\/github\.com\//.test(d.url || '') ? d.url.replace(/\.git$/, '') + '.git' : 'YOUR-PROJECT-LINK';
  box.replaceChildren(el('summary', null, 'How to take these files out of older versions'),
    el('p', null, 'Anyone can still open older versions of your project. Git’s own tool can rewrite them without these files. If your app needs one of them, first keep a copy somewhere private.'),
    el('pre', 'sug', ['pip install git-filter-repo', `git clone ${url} cleaned`, 'cd cleaned', `git filter-repo --invert-paths ${files.map((f) => `--path "${f}"`).join(' ')}`, `git remote add origin ${url}`, 'git push --force --all', 'git push --force --tags'].join('\n')),
    el('p', null, 'Everyone who works on the project has to download it again afterwards. Copies that others already made stay as they are, so still replace every key that was in these files.'));
}

/* ---- saved projects: the visitor's own browser, or their own server if it has a data folder ---- */
// Records also arrive from files on the visitor's disk, so check their shape before using them.
function goodRecord(r) {
  return !!r && /^[\w.-]{1,100}\/[\w.-]{1,100}$/.test(r.repo) && /^(https:\/\/github\.com\/[\w./-]+|folder:.+)$/.test(r.url) && Number.isFinite(r.at) && Number.isFinite(r.score)
    && Array.isArray(r.issues) && r.issues.every((i) => i && typeof i.id === 'string' && typeof i.title === 'string' && /^(critical|high|medium|low)$/.test(i.severity))
    && ['chat', 'log', 'scores'].every((k) => r[k] === undefined || Array.isArray(r[k]));
}

const Saved = (() => {
  let config = null, db = null;
  const ready = fetch('/api/config').then((r) => r.json()).catch(() => ({ ai: null, storage: 'browser' })).then((c) => (config = c));
  const owner = () => {
    const name = 'helperbot-owner' + Account.space();
    let k = localStorage.getItem(name);
    if (!/^[0-9a-f]{64}$/.test(k || '')) {
      k = [...crypto.getRandomValues(new Uint8Array(32))].map((b) => b.toString(16).padStart(2, '0')).join('');
      localStorage.setItem(name, k);
    }
    return k;
  };
  const server = async (method, body) => {
    const r = await fetch('/api/records', { method, headers: { 'Content-Type': 'application/json', 'X-Helperbot-Owner': owner() }, body: body && JSON.stringify(body) });
    const v = await r.json();
    if (!r.ok) throw new Error(v.error);
    return v;
  };
  const open = (space = Account.space()) => new Promise((ok, no) => {
    const q = indexedDB.open('helperbot' + space, 4);
    // Lists read "records", which stay small. The full results of a scan are ten times the size and
    // rarely needed, so they sit in "results" until someone opens them.
    q.onupgradeneeded = (e) => {
      for (const [n, k] of [['records', 'repo'], ['meta', 'key'], ['results', 'repo'], ['files', 'repo']]) if (!q.result.objectStoreNames.contains(n)) q.result.createObjectStore(n, { keyPath: k });
      if (e.oldVersion && e.oldVersion < 3) {
        const recs = q.transaction.objectStore('records'), res = q.transaction.objectStore('results');
        recs.openCursor().onsuccess = (x) => { const c = x.target.result; if (!c) return; if (c.value.result) { res.put({ repo: c.value.repo, result: c.value.result }); c.update(small(c.value)); } c.continue(); };
      }
    };
    q.onsuccess = () => { q.result.onversionchange = () => { q.result.close(); db = null; }; ok(q.result); };
    q.onerror = () => no(q.error);
  });
  const tx = async (name, mode, run, space) => {
    const own = space === undefined, d = own ? await (db || (db = open())) : await open(space);
    return new Promise((ok, no) => {
      const q = run(d.transaction(name, mode).objectStore(name));
      q.onsuccess = () => { ok(q.result); if (!own) d.close(); };
      q.onerror = () => no(q.error);
    });
  };
  const small = ({ result, ...r }) => (result ? { ...r, full: true, kind: result.profile ? { label: result.profile.label, stack: result.profile.stack } : null } : r);
  const written = new WeakSet();
  const local = (mode, run) => tx('records', mode, run);
  const onServer = () => config.storage === 'server';
  return {
    config: () => ready,
    async all() { await ready; return (onServer() ? (await server('GET')).records : await local('readonly', (s) => s.getAll())).filter(goodRecord).sort((a, b) => b.at - a.at); },
    async put(rec) {
      await ready;
      if (!Prefs.get('keep')) return;
      const r = Prefs.get('keepChats') ? rec : { ...rec, chat: [] };
      if (onServer()) { const { result, ...rest } = r; await server('PUT', rest); } else {
        // A tick changes a few bytes; only write the results again when there is a new scan.
        if (r.result && !written.has(r.result)) { await tx('results', 'readwrite', (s) => s.put({ repo: r.repo, result: r.result })); written.add(r.result); }
        await local('readwrite', (s) => s.put(small(r)));
      }
      Folder.write(r);
    },
    async remove(repo) { await ready; return onServer() ? server('DELETE', { repo }) : local('readwrite', (s) => s.delete(repo)).then(() => tx('results', 'readwrite', (s) => s.delete(repo))).then(() => tx('files', 'readwrite', (s) => s.delete(repo))); },
    // The downloads of the last few scans, so they are still there tomorrow. They can be large, so older ones make room.
    files: {
      async put(f) {
        await ready;
        const write = (v) => tx('files', 'readwrite', (s) => s.put(v));
        // Safari's private windows can't store files as such, only what is in them.
        await write(f).catch(async () => write({ ...f, zip: await f.zip.arrayBuffer(), applied: f.applied && (await f.applied.arrayBuffer()) }));
        let used = 0, n = 0;
        for (const [, k, size] of (await this.ages()).sort((a, b) => b[0] - a[0])) { used += size; if (++n > 1 && (n > 5 || used > 300e6)) await tx('files', 'readwrite', (s) => s.delete(k)); }
      },
      // When each was saved, whose it is, and how many bytes it takes.
      async ages() {
        const all = [], weight = (b) => (b ? b.size || b.byteLength || 0 : 0);
        for (const k of await tx('files', 'readonly', (s) => s.getAllKeys())) { const x = await tx('files', 'readonly', (s) => s.get(k)); all.push([x.at, k, weight(x.zip) + weight(x.applied)]); }
        return all;
      },
      // What is kept only so it doesn't have to be fetched or made again.
      async used() { return { bytes: (await this.ages()).reduce((a, x) => a + x[2], 0), versions: window.caches ? (await (await caches.open('helperbot-commits')).keys()).length : 0 }; },
      async clear() { await tx('files', 'readwrite', (s) => s.clear()); if (window.caches) await caches.delete('helperbot-commits'); },
      get: (repo) => tx('files', 'readonly', (s) => s.get(repo)).then((f) => { const whole = (b) => (b instanceof ArrayBuffer ? new Blob([b], { type: 'application/zip' }) : b); return f && { ...f, zip: whole(f.zip), applied: whole(f.applied) }; }).catch(() => null),
    },
    async full(r) { if (r.result || !r.full) return r; const x = await tx('results', 'readonly', (s) => s.get(r.repo)); if (!x) return { ...r, full: false }; written.add(x.result); return { ...r, result: x.result }; },
    meta: { get: (key) => tx('meta', 'readonly', (s) => s.get(key)).then((x) => x && x.value), set: (key, value) => tx('meta', 'readwrite', (s) => s.put({ key, value })) },
    // Projects saved before signing in, so they can be brought along.
    signedOut: () => tx('records', 'readonly', (s) => s.getAll(), '').then((all) => all.filter(goodRecord)),
    signedOutFull: (r) => tx('results', 'readonly', (s) => s.get(r.repo), '').then((x) => (x ? { ...r, result: x.result } : r)),
    async wipe() {
      if (onServer()) for (const r of await this.all()) await server('DELETE', { repo: r.repo });
      if (db) (await db).close();
      db = null;
      await new Promise((done) => { const q = indexedDB.deleteDatabase('helperbot' + Account.space()); q.onsuccess = q.onerror = q.onblocked = done; });
      localStorage.removeItem('helperbot-owner' + Account.space());
      if (window.caches) await caches.delete('helperbot-commits').catch(() => {});
    },
  };
})();

async function renderSaved() {
  let recs = [];
  try { recs = await Saved.all(); } catch (e) { /* storage is blocked: the page still works, nothing is remembered */ }
  $('saved').classList.toggle('hidden', !recs.length);
  $('saved-list').replaceChildren(...recs.slice(0, 3).map((r) => {
    const li = el('li'), left = r.issues.filter((i) => !i.done && !i.off && !i.solved).length;
    const open = el('button', 'linkish ttl', r.repo);
    open.type = 'button';
    open.onclick = () => openSaved(r);
    li.append(open, el('span', 'where', `${r.score}/100, ${left} to do`));
    return li;
  }));
  renderProjects(recs);
}

function startScan(url) {
  location.hash = '#scan';
  urlInput.value = url.replace(/^folder:/, '');
  form.requestSubmit();
}
async function openSaved(r, stay) {
  try { r = await Saved.full(r); } catch (e) { /* scan it again instead */ }
  if (!r.result) return stay ? undefined : startScan(r.url);
  if (!stay) location.hash = '#scan';
  Show.stop();
  polling = '';
  go.disabled = false;
  hideProfileConfirm();
  Screen.set({ repo: r.repo });
  runSec.classList.add('hidden');
  const f = await Saved.files.get(r.repo);
  try { renderResult({ result: r.result, ...(f && f.zip && f.at >= r.at - 600000 ? Mine.files(f) : {}) }, r); } catch (e) { resultSec.classList.add('hidden'); startScan(r.url); }
}

// What the visitor has worked on. Shown under Projects.
function logWork(what) {
  if (!desk) return;
  desk.rec.log = [...(desk.rec.log || []), { at: Date.now(), what }].slice(-100);
  return saveDesk().then(renderSaved);
}

/* ---- to-do list and assistant for the scan on screen ---- */
let desk = null;

async function openDesk(job, d, saved) {
  const cfg = await Saved.config();
  let before = null;
  try { before = (await Saved.all()).find((r) => r.repo === d.repo) || null; } catch (e) { /* see renderSaved */ }
  const old = new Map((before ? before.issues : []).map((i) => [i.id, i]));
  const now = new Set(d.issues.map((i) => i.id));
  const gone = [...old.keys()].filter((k) => !now.has(k)).length;
  const stillThere = d.issues.filter((i) => old.has(i.id) && old.get(i.id).done).length;
  desk = {
    jobId: job.id, own: !job.id || Mine.is(job.id), busy: false, result: { repo: d.repo, issues: d.issues, leaks: d.leaks, scores: d.scores, added: d.added, profile: d.profile, compare: d.compare },
    rec: saved || {
      repo: d.repo, url: d.url, at: Date.now(), score: d.scores.before,
      // Ticks are cleared on a new scan: if a finding is still here, it isn't fixed yet.
      // What someone marked as harmless stays marked: that doesn't change until the line does.
      issues: d.issues.map((i) => ({ id: i.id, n: i.n, title: i.title, severity: i.severity, file: i.file, line: i.line, sure: i.sure, solved: !!i.solved, done: false, off: !!(old.get(i.id) || {}).off })),
      chat: before ? before.chat || [] : [],
      scores: [...(before ? before.scores || [{ at: before.at, score: before.score }] : []), { at: Date.now(), score: d.scores.before }].slice(-30),
      log: [...(before ? before.log || [] : []), { at: Date.now(), what: `Scanned: ${d.scores.before} out of 100, ${plural(d.issues.filter((i) => !i.solved).length, 'thing')} to do${gone ? `, ${gone} fixed since last time` : ''}` }].slice(-100),
      result: d,
    },
  };
  desk.since = saved ? '' : before ? [gone ? `${gone} fixed since your last scan.` : '', stillThere ? `${plural(stillThere, 'item')} you ticked ${stillThere === 1 ? 'is' : 'are'} still in the code.` : ''].filter(Boolean).join(' ') : '';
  $('chat-sub').textContent = !cfg.ai || desk.own ? 'Your questions stay on this device.'
    : cfg.ai.local ? `Answered by ${cfg.ai.model} on this server. Your findings stay here.`
    : `Answered by ${cfg.ai.model}. Your question and findings are sent to ${cfg.ai.host}, with keys masked.`;
  $('chat-ideas').replaceChildren(...['What should I fix first?', 'Are any keys exposed?', 'How do I switch on the added files?', 'Did the repairs break anything?'].map((q) => {
    const b = el('button', 'idea', q); b.type = 'button'; b.onclick = () => askDesk(q); return b;
  }));
  renderTodo();
  renderChat();
  document.querySelector('.desk').classList.toggle('solo', !Prefs.get('chat'));
  renderLocal();
  if (Prefs.get('autoAI')) startLocalIfSaved();
  if (!saved) await saveDesk();
  renderSaved();
  if (!saved) afterScan(job, d);
}

async function saveDesk() {
  try { await Saved.put(desk.rec); } catch (e) { desk.unsaved = true; renderTodo(); }
}

// The score if what someone marked as harmless is left out. The same sum as score() in model.rs.
function scoreWithout(off) {
  const all = (desk.rec.result || {}).weight, issues = desk.result.issues || [];
  if (!all || !off.length || !issues.every((i) => i.weight)) return null;
  const ids = new Set(off.map((i) => i.id)), gone = issues.filter((i) => ids.has(i.id));
  const low = all[0] - gone.reduce((t, i) => t + i.weight[0], 0), rest = all[1] - gone.reduce((t, i) => t + i.weight[1], 0);
  const score = Math.round(4000 / (40 + Math.min(low, 10) + rest));
  return issues.some((i) => i.severity === 'critical' && i.sure !== 'check' && !ids.has(i.id)) ? Math.min(39, score) : score;
}

function setOff(i, off) {
  i.off = off;
  logWork(`${off ? 'Marked as not a problem' : 'Put back'} #${i.n}: ${i.title}`);
  renderTodo();
}

// What is wrong, how to repair it, and how a visitor's value gets there.
const reading = new Set();
function howTo(f, i) {
  const d = el('details', 'howto');
  d.open = reading.has(i.id);
  d.addEventListener('toggle', () => (d.open ? reading.add(i.id) : reading.delete(i.id)));
  const top = el('summary', null, 'How to fix it');
  d.append(top);
  if (f.explain) d.append(el('p', null, f.explain));
  d.append(el('p', null, f.fix));
  if (f.rotate) d.append(el('p', null, 'Replace this key where it was issued. Moving it doesn’t undo the leak.'));
  if (f.tried) d.append(el('p', null, `We tried to repair this for you and took it back: ${f.tried.replace(/`/g, '')}.`));
  const sample = f.suggested || f.example;
  if (sample) d.append(el('pre', 'sug', sample));
  const sure = sureTag(f);
  if (sure && f.why) { const p = el('p', 'surely'); p.append(sure, ' ' + f.why); d.append(p); }
  if (f.route && f.route.length > 1) d.append(el('p', null, 'The way there:'), routeList(f.route));
  return d;
}

function renderTodo() {
  const mine = desk.rec.issues.filter((i) => !(Prefs.get('hideLow') && i.severity === 'low')), items = mine.filter((i) => !i.off && !i.solved), done = mine.filter((i) => !i.off && i.solved), off = mine.filter((i) => i.off), left = items.filter((i) => !i.done).length;
  const without = scoreWithout(off);
  $('todo-n').textContent = left || '';
  $('todo-sub').textContent = [desk.since, desk.unsaved ? 'This browser is blocking storage, so ticks won’t be remembered.' : (items.length ? 'Tick things off as you fix them. Scan again to confirm.' : 'Nothing. Scan again after big changes.'), without == null ? '' : `Leaving out what you marked, your score is ${without}.`].filter(Boolean).join(' ');
  const wide = $('todo-list').children.length > 8, full = new Map((desk.result.issues || []).map((i) => [i.id, i]));
  shortList($('todo-list'), $('todo-more'), items, 8, (i) => {
    const li = el('li', i.severity + (i.done ? ' did' : ''));
    const label = el('label'), box = el('input');
    box.type = 'checkbox'; box.checked = i.done;
    box.onchange = () => { i.done = box.checked; li.classList.toggle('did', i.done); $('todo-n').textContent = items.filter((x) => !x.done).length || ''; logWork(`${i.done ? 'Fixed' : 'Reopened'} #${i.n}: ${i.title}`); };
    const text = el('span'), sure = i.sure === 'confirmed' || i.sure === 'check' ? sureTag(i) : null;
    text.append(el('span', 'num', '#' + i.n), document.createTextNode(' ' + i.title + ' '));
    if (sure) text.append(sure);
    text.append(el('span', 'where', where(i)));
    label.append(box, text);
    const f = full.get(i.id), body = el('div', 'item');
    body.append(label);
    if (f) body.append(howTo(f, i));
    const act = el('div', 'acts'), ask = el('button', 'linkish', 'Explain'), no = el('button', 'linkish quiet', 'Not a problem');
    ask.type = no.type = 'button';
    ask.setAttribute('aria-label', 'Explain #' + i.n);
    ask.onclick = () => askDesk('Explain #' + i.n);
    no.setAttribute('aria-label', `#${i.n} is not a problem`);
    no.onclick = () => { setOff(i, true); undoBar(`#${i.n} marked as not a problem.`, () => setOff(i, false)); };
    act.append(ask, no);
    li.append(body, act);
    return li;
  });
  if (wide && !$('todo-more').classList.contains('hidden')) $('todo-more').click();
  const fixed = $('todo-done');
  fixed.classList.toggle('hidden', !done.length);
  fixed.querySelector('summary').textContent = `${plural(done.length, 'problem')} already repaired in the copy`;
  fixed.querySelector('ul').replaceChildren(...done.map((i) => { const li = el('li'); li.append(`#${i.n} ${i.title} `, el('code', null, where(i))); if (full.get(i.id)) li.append(howTo(full.get(i.id), i)); return li; }));
  const bin = $('todo-off');
  bin.classList.toggle('hidden', !off.length);
  bin.querySelector('summary').textContent = `${off.length} marked as not a problem`;
  bin.querySelector('ul').replaceChildren(...off.map((i) => {
    const li = el('li'), back = el('button', 'linkish', 'Put back');
    back.type = 'button';
    back.setAttribute('aria-label', 'Put back #' + i.n);
    back.onclick = () => setOff(i, false);
    li.append(`#${i.n} ${i.title} `, el('code', null, where(i)), ' ', back);
    return li;
  }));
}

function bubble(m) {
  const b = el('div', 'msg ' + (m.role === 'assistant' ? 'bot' : 'me'));
  b.append(frag(m.text));
  if (m.words || m.thinking) {
    const w = el('div', 'words');
    w.append(el('div', 'words-h', m.thinking ? 'The AI is putting this in plain words…' : 'In plain words, by the AI'));
    if (m.words) w.append(frag(m.words));
    b.append(w);
  }
  if (m.note) b.append(el('div', 'note', m.note));
  return b;
}
function renderChat(waiting) {
  const log = $('chat-log'), chat = desk.rec.chat;
  log.replaceChildren(...chat.map(bubble));
  if (waiting) log.append(bubble({ role: 'user', text: waiting }), el('div', 'msg bot wait', 'Reading your results…'));
  log.classList.toggle('hidden', !chat.length && !waiting);
  log.scrollTop = log.scrollHeight;
}

// With no AI connected to the server, everything is answered here, so questions never leave this device.
async function answer(mine, q, history) {
  if (!(await Saved.config()).ai || mine.own) {
    const d = await Local.load();
    if (d) return d.ask(mine.result, q, history, (a) => {
      if (desk !== mine) return;
      $('chat-log').querySelector('.wait')?.replaceWith(bubble({ role: 'assistant', text: a.text, thinking: true }));
      $('chat-log').scrollTop = $('chat-log').scrollHeight;
    });
  }
  if (!mine.jobId || mine.own) throw new Error('Scan again to ask about this project.');
  const r = await fetch(`/api/jobs/${mine.jobId}/ask`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ question: q, history }) });
  const a = await r.json();
  if (!r.ok) throw new Error(a.error);
  return a;
}

/* ---- the AI that runs on the visitor's own device ---- */
const Local = { on: false, busy: false, device: null, model: null, load() { return this.device ? Promise.resolve(this.device) : import('/static/device.js').then((m) => (this.device = m.Device)).catch(() => null); } };
const size = (b) => (b >= 1e9 ? (b / 1e9).toFixed(1) + ' GB' : b >= 1e6 ? Math.round(b / 1e6) + ' MB' : Math.max(1, Math.round(b / 1e3)) + ' KB');

async function renderLocal(error) {
  const cfg = await Saved.config(), d = cfg.ai || !(cfg.device || []).length || Prefs.get('model') === 'off' ? null : await Local.load();
  Local.model = d && d.supported() ? cfg.device.find((m) => m.name === Prefs.get('model')) || d.choose(cfg.device) : null;
  const m = Local.model, box = $('local');
  box.classList.toggle('hidden', !d);
  if (!d || Local.busy) return;
  $('local-bar').classList.add('hidden');
  $('local-go').classList.toggle('hidden', !m || Local.on);
  const have = m && (await d.has(m));
  $('local-off').classList.toggle('hidden', !have);
  $('local-off').textContent = 'Remove from this device';
  $('local-go').textContent = have ? 'Turn on the AI (beta)' : m ? `Try the AI, beta (${size(m.bytes)})` : '';
  $('local-text').textContent = error || (Local.on ? `${m.name} is running on this device. Your scan’s own answer always comes first. The AI only explains it, and is checked against the scan. It can still word something badly, so go by the scan.`
    : have ? 'The AI is saved on this device and ready to turn on.'
    : m ? 'Answers come straight from your scan. You can add an AI that also explains them in plain words. It runs on this device and downloads once.'
    : 'Answers come straight from your scan. This device or browser can’t run the AI.');
}

async function startLocalIfSaved() {
  await renderLocal();
  if (Local.model && !Local.on && !Local.busy && (await Local.device.has(Local.model))) $('local-go').click();
}
$('local-go').addEventListener('click', async () => {
  const d = Local.device, m = Local.model, bar = $('local-bar');
  let error = '';
  Local.busy = true;
  $('local-go').classList.add('hidden');
  $('local-off').classList.remove('hidden');
  $('local-off').textContent = 'Cancel';
  bar.classList.remove('hidden');
  try {
    await d.start(m, (step, part) => {
      if (step === 'load') { bar.removeAttribute('value'); $('local-off').classList.add('hidden'); } else bar.value = part;
      $('local-text').textContent = step === 'download' ? `Downloading… ${Math.round(part * 100)}% of ${size(m.bytes)}` : step === 'check' ? 'Checking the download…' : 'Starting the AI…';
    });
    Local.on = true;
  } catch (e) { error = e.name === 'AbortError' || /abort/i.test(e.message) ? 'Download stopped.' : `The AI couldn’t start: ${e.message}`; }
  Local.busy = false;
  renderLocal(error);
});
$('local-off').addEventListener('click', async () => {
  if (Local.busy) return Local.device.cancel();
  await Local.device.remove(Local.model);
  Local.on = false;
  renderLocal();
});

async function askDesk(q) {
  q = q.trim();
  if (!desk || desk.busy || !q) return;
  const mine = desk;
  mine.busy = true;
  $('chat-go').disabled = true;
  renderChat(q);
  let failed = null;
  try {
    const history = mine.rec.chat.slice(-8).map((m) => ({ role: m.role, text: m.text }));
    const a = await answer(mine, q, history);
    // Save the masked copy of the question, never what was typed.
    mine.rec.chat.push({ role: 'user', text: a.question, note: a.masked ? 'A key in your message was masked before it was sent on or saved.' : undefined }, { role: 'assistant', text: a.text, words: a.words || undefined, note: a.note || undefined });
    mine.rec.chat = mine.rec.chat.slice(-60);
    $('chat-q').value = '';
  } catch (err) { failed = err.message || 'The assistant could not be reached.'; }
  mine.busy = false;
  if (desk !== mine) return;
  $('chat-go').disabled = false;
  renderChat();
  if (failed) { $('chat-log').classList.remove('hidden'); $('chat-log').append(el('div', 'msg bot fail', failed)); }
  else saveDesk();
}
$('chat-form').addEventListener('submit', (e) => { e.preventDefault(); askDesk($('chat-q').value); });

// If the opening scene never started, don't keep anyone waiting for it.
addEventListener('load', () => { const i = document.getElementById('intro'); if (i && !i.classList.contains('playing')) i.remove(); });
