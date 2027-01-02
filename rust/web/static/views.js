'use strict';
/* ---- Scan, Projects, Settings ---- */
const VIEWS = { scan: document.title, projects: 'Projects: Helper Bot', settings: 'Settings: Helper Bot', app: 'Get the app: Helper Bot', privacy: 'Privacy: Helper Bot' };
function showView(first) {
  const name = VIEWS[location.hash.slice(1)] ? location.hash.slice(1) : 'scan';
  for (const v in VIEWS) {
    $('view-' + v).hidden = v !== name;
    const a = document.querySelector(`.tabs [data-view=${v}]`);
    if (a) { if (v === name) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current'); }
  }
  slide(document.querySelector('.tabs'), document.querySelector('.tabs [aria-current]'));
  document.title = VIEWS[name];
  if (first === true) return;
  if (!(name === 'scan' && !resultSec.classList.contains('hidden'))) scrollTo(0, 0);
  const h = $('view-' + name).querySelector('h1[tabindex]');
  if (h) h.focus({ preventScroll: true });
}
addEventListener('hashchange', showView);
// It changes with every scan, so it is counted when someone looks.
addEventListener('hashchange', () => { const u = location.hash === '#settings' && document.querySelector('.used'); if (u) u.count(); });

/* ---- colours: the new look spreads out in a circle from where you clicked ---- */
function changeColours(to, e) {
  const root = document.documentElement;
  const r = e && e.currentTarget ? e.currentTarget.getBoundingClientRect() : { left: innerWidth / 2, top: innerHeight / 2, width: 0, height: 0 };
  // A click made with the keyboard has no position, so start from the middle of the control.
  const x = (e && e.clientX) || r.left + r.width / 2, y = (e && e.clientY) || r.top + r.height / 2;
  const update = () => { Prefs.set('theme', to); return renderSettings(); };
  if (!document.startViewTransition || document.hidden || Prefs.calm()) return update();
  const far = Math.ceil(Math.hypot(Math.max(x, innerWidth - x), Math.max(y, innerHeight - y)));
  root.classList.add('spreading');
  const t = document.startViewTransition(update);
  t.ready.then(() => root.animate({ clipPath: [`circle(0px at ${x}px ${y}px)`, `circle(${far}px at ${x}px ${y}px)`] }, { duration: 600, easing: 'ease-in', pseudoElement: '::view-transition-new(root)' })).catch(() => {});
  t.finished.catch(() => {}).finally(() => root.classList.remove('spreading'));
}
$('theme').addEventListener('click', (e) => changeColours(document.documentElement.dataset.theme === 'ember' ? 'paper' : 'ember', e));

/* ---- a folder on the visitor's own computer ---- */
const Folder = {
  supported: 'showDirectoryPicker' in window,
  dir: null, state: 'none', queue: Promise.resolve(), error: '',
  name(repo) { return repo.replace('/', '--'); },
  async init() {
    if (!this.supported) return;
    try {
      this.dir = (await Saved.meta.get('folder')) || null;
      if (this.dir) this.state = (await this.dir.queryPermission({ mode: 'readwrite' })) === 'granted' ? 'ok' : 'ask';
      if (this.state === 'ok') await this.sync();
    } catch (e) { this.lost(e); }
  },
  lost(e) {
    if (!this.dir) return;
    this.state = e && e.name === 'NotFoundError' ? 'gone' : 'ask';
    drawFolder();
  },
  async choose() {
    const dir = await showDirectoryPicker({ id: 'helperbot', mode: 'readwrite', startIn: 'documents' });
    this.dir = dir;
    this.state = 'ok';
    await Saved.meta.set('folder', dir);
    await this.sync();
  },
  async reconnect() {
    if ((await this.dir.requestPermission({ mode: 'readwrite' })) !== 'granted') return;
    this.state = 'ok';
    await this.sync();
  },
  async forget() { this.dir = null; this.state = 'none'; await Saved.meta.set('folder', null); },
  // Read projects already in the folder (from another browser, say), then write ours. The newer one wins.
  async sync() {
    const mine = new Map((await Saved.all()).map((r) => [r.repo, r])), removed = (await Saved.meta.get('removed')) || {};
    for await (const [, h] of this.dir.entries()) {
      if (h.kind !== 'directory') continue;
      try {
        const f = await (await h.getFileHandle('project.json')).getFile();
        const r = f.size < 5e6 ? JSON.parse(await f.text()) : null;
        if (!goodRecord(r) || r.at <= (removed[r.repo] || 0)) continue;
        const last = (x) => Math.max(x.at, ...(x.log || []).map((l) => l.at || 0));
        if (!mine.has(r.repo) || last(r) > last(mine.get(r.repo))) { mine.set(r.repo, r); await Saved.put(r); }
      } catch (e) { /* not one of ours */ }
    }
    for (const r of mine.values()) this.write(await Saved.full(r));
    await this.queue;
  },
  async file(repo, name, data) {
    const d = await this.dir.getDirectoryHandle(this.name(repo), { create: true });
    const w = await (await d.getFileHandle(name, { create: true })).createWritable();
    await w.write(data);
    await w.close();
  },
  // One write at a time, so a quick second tick can't overtake the first.
  write(rec) {
    if (this.state !== 'ok') return;
    const body = JSON.stringify(rec, null, 1), report = rec.result && rec.result.report_md;
    this.queue = this.queue.then(async () => {
      await this.file(rec.repo, 'project.json', body);
      if (report) await this.file(rec.repo, 'REPORT.md', report);
    }).catch((e) => this.lost(e));
  },
  async saveZip(repo, name, url) {
    const r = await fetch(url);
    if (!r.ok) throw new Error('download failed');
    await this.file(repo, name, await r.blob());
  },
};

// Put the finished files in the visitor's folder, then have our own copy deleted.
async function afterScan(job, d) {
  if (Folder.state !== 'ok' || !Prefs.get('zips') || !Prefs.get('keep') || !job.download) return;
  const mine = desk;
  try {
    await Folder.saveZip(d.repo, 'added-files-only.zip', job.download);
    if (job.download_applied) await Folder.saveZip(d.repo, 'repaired-copy.zip', job.download_applied);
    await Folder.queue;
    if (Folder.state !== 'ok') return;
  } catch (e) { return Folder.lost(e); }
  const cfg = await Saved.config();
  let gone = false;
  // With an AI on the server, its answers need the scan to stay there.
  if (Prefs.get('dropCopy') && !cfg.ai && !APP.on && !Mine.is(job.id)) gone = await fetch('/api/jobs/' + job.id, { method: 'DELETE' }).then((r) => r.ok).catch(() => false);
  if (desk !== mine) return;
  const n = $('from-saved');
  n.textContent = `Saved to ${Folder.dir.name}/${Folder.name(d.repo)} on this computer.${gone ? ' The copy on our server has been deleted.' : ''}`;
  n.classList.remove('hidden');
  if (gone) { mine.jobId = null; renderGet({}, d); $('get-note').textContent = 'The repaired copy is in that folder.'; }
}

function notifyDone(title, body) {
  if (Prefs.get('notify') && document.hidden && 'Notification' in window && Notification.permission === 'granted') new Notification(title, { body, icon: '/favicon.svg' });
}

/* ---- small pieces ---- */
function button(text, cls, run) { const b = el('button', cls, text); b.type = 'button'; b.addEventListener('click', run); return b; }
function say(id, text) { $(id).textContent = text; $(id).classList.toggle('hidden', !text); }
function ago(t) {
  const m = Math.round((Date.now() - t) / 60000), f = new Intl.RelativeTimeFormat(undefined, { numeric: 'auto' });
  return m < 1 ? 'just now' : m < 60 ? f.format(-m, 'minute') : m < 1440 ? f.format(-Math.round(m / 60), 'hour') : m < 43200 ? f.format(-Math.round(m / 1440), 'day') : new Date(t).toLocaleDateString();
}
function svg(tag, at) { const e = document.createElementNS('http://www.w3.org/2000/svg', tag); for (const k in at) e.setAttribute(k, at[k]); return e; }
async function act(run, note) {
  try { await run(); } catch (e) {
    if (e.name === 'AbortError') return; // closed the folder window
    say(note, e.name === 'SecurityError' || e.name === 'NotAllowedError' ? 'The browser didn’t allow that folder. Try another one, such as a new folder in Documents.' : 'That didn’t work: ' + e.message);
  }
  drawFolder();
  renderSaved();
}

/* ---- Projects ---- */
function drawFolder() {
  const box = $('folder'), n = 'projects-note';
  const text = el('div');
  const put = (h, p, ...b) => { text.append(el('strong', null, h), el('p', null, p)); const g = el('div', 'folder-go'); g.append(...b); box.replaceChildren(text, ...(b.length ? [g] : [])); };
  box.className = 'folder ' + Folder.state;
  if (!Prefs.get('keep')) return put('Nothing is being saved', 'You turned saving off in Settings, so projects disappear when you close this page.', button('Turn saving on', 'primary', () => { Prefs.set('keep', true); renderSettings(); drawFolder(); }));
  const pick = (t, cls) => button(t, cls, () => act(async () => { say(n, ''); await Folder.choose(); }, n));
  if (!Folder.supported) return put('Saved in this browser', 'This browser can’t save straight into a folder. Chrome and Edge on a computer can. Here, you can download a backup instead.', button('Download a backup', 'primary', exportAll));
  if (Folder.state === 'ok') return put(`Saving to “${Folder.dir.name}” on this computer`, 'Each project has its own folder there, with its report, to-do list and downloads.', pick('Change folder', 'linkish'), button('Stop saving there', 'linkish quiet', () => act(() => Folder.forget(), n)));
  if (Folder.state === 'ask') return put(`Reconnect “${Folder.dir.name}”`, 'The browser needs your permission again before it can save there. Until then, projects are kept in this browser.', button('Reconnect', 'primary', () => act(() => Folder.reconnect(), n)), pick('Choose another folder', 'linkish'));
  if (Folder.state === 'gone') return put('Your folder has moved or been deleted', 'Projects are still kept in this browser. Choose a folder to save them again.', pick('Choose a folder', 'primary'));
  put('Keep your projects in a folder on this computer', 'Pick or make a folder. Helper Bot adds one folder per project, with its report, to-do list and downloads. For now they are kept in this browser only.', pick('Choose a folder', 'primary'));
}

function ring(score) {
  const s = svg('svg', { viewBox: '0 0 64 64', class: 'ring', role: 'img', 'aria-label': `Score ${score} out of 100` }), c = 2 * Math.PI * 27;
  s.append(svg('circle', { cx: 32, cy: 32, r: 27, class: 'ring-bg' }), svg('circle', { cx: 32, cy: 32, r: 27, class: 'ring-on', 'stroke-dasharray': c, 'stroke-dashoffset': c * (1 - Math.max(0, Math.min(100, score)) / 100), transform: 'rotate(-90 32 32)' }));
  const t = svg('text', { x: 32, y: 38, 'text-anchor': 'middle' });
  t.textContent = score;
  s.append(t);
  return s;
}

const opened = new Set();
function renderProjects(recs) {
  drawFolder();
  const list = $('project-list');
  if (!recs.length) {
    const li = el('li', 'empty');
    li.append(el('p', null, 'No projects yet. Scan one and it will show up here.'), button('Scan a project', 'primary', () => { location.hash = '#scan'; urlInput.focus(); }));
    return list.replaceChildren(li);
  }
  list.replaceChildren(...recs.map((r) => {
    const li = el('li'), done = r.issues.filter((i) => i.done && !i.off && !i.solved).length, left = r.issues.filter((i) => !i.off && !i.solved).length - done;
    const main = el('div', 'pj-main'), facts = el('p', 'pj-facts');
    facts.append(`Scanned ${ago(r.at)}. `, left ? `${plural(left, 'thing')} to do` : 'Nothing left to do', done ? `, ${done} ticked off.` : '.');
    const kind = r.kind || (r.result && r.result.profile);
    main.append(el('h2', null, r.repo));
    if (kind && kind.label) main.append(el('p', 'pj-kind', kind.label + (kind.stack ? `, built with ${kind.stack}` : '')));
    main.append(facts);
    const scores = (r.scores || []).map((s) => s.score).filter(Number.isFinite);
    if (scores.length > 1 && scores.some((s) => s !== scores[0])) main.append(el('p', 'pj-kind', `Score so far: ${scores.slice(-6).join(' → ')}`));
    const go = el('div', 'pj-go');
    if (r.full || r.result) go.append(button('Open results', 'primary', () => openSaved(r)));
    go.append(button('Scan again', 'linkish', () => startScan(r.url)));
    const rm = button('Remove', 'linkish quiet', async () => {
      if (rm.dataset.sure !== '1') { rm.dataset.sure = '1'; rm.textContent = 'Really remove?'; setTimeout(() => { rm.dataset.sure = ''; rm.textContent = 'Remove'; }, 4000); return; }
      const removed = (await Saved.meta.get('removed').catch(() => null)) || {};
      removed[r.repo] = Date.now();
      await Saved.meta.set('removed', removed).catch(() => {});
      await Saved.remove(r.repo);
      if (desk && desk.rec.repo === r.repo) { desk = null; Screen.set(null); resultSec.classList.add('hidden'); }
      say('projects-note', Folder.state === 'ok' ? `${r.repo} is off this list. Its files are still in ${Folder.dir.name}/${Folder.name(r.repo)}.` : `${r.repo} has been removed.`);
      renderSaved();
    });
    rm.setAttribute('aria-label', 'Remove ' + r.repo);
    go.append(rm);
    li.append(ring(r.score), main, go);
    const log = (r.log || []).filter((l) => l && Number.isFinite(l.at) && typeof l.what === 'string');
    if (log.length) {
      const d = el('details', 'work'), ol = el('ol');
      d.open = opened.has(r.repo);
      d.addEventListener('toggle', () => (d.open ? opened.add(r.repo) : opened.delete(r.repo)));
      d.append(el('summary', null, 'What you worked on'));
      log.slice(-12).reverse().forEach((l) => { const x = el('li'); const t = el('time', null, ago(l.at)); t.dateTime = new Date(l.at).toISOString(); x.append(t, el('span', null, l.what)); ol.append(x); });
      d.append(ol);
      li.append(d);
    }
    return li;
  }));
}

/* ---- Settings ---- */
async function exportAll() {
  const blob = new Blob([JSON.stringify({ helperbot: 1, saved: new Date().toISOString(), projects: await Promise.all((await Saved.all()).map((r) => Saved.full(r))) })], { type: 'application/json' });
  const a = el('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'helper-bot-backup.json';
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 10000);
}
function importAll() {
  const f = el('input');
  f.type = 'file';
  f.accept = '.json,application/json';
  f.onchange = async () => {
    try {
      const all = JSON.parse(await f.files[0].text()).projects.filter(goodRecord), have = new Map((await Saved.all()).map((r) => [r.repo, r.at]));
      const fresh = all.filter((r) => !(have.get(r.repo) >= r.at));
      for (const r of fresh) await Saved.put(r);
      say('settings-note', fresh.length ? `Added ${plural(fresh.length, 'project')} from the backup.` : 'Everything in that backup is already here.');
      renderSaved();
    } catch (e) { say('settings-note', 'That file isn’t a Helper Bot backup.'); }
  };
  f.click();
}

// A row is [title, explanation, control]. A control is a list of choices, or a switch.
const pick = (key, choices, then) => ({ key, choices, then });
const flip = (key, then) => ({ key, then });
async function settingsList() {
  const cfg = await Saved.config(), models = cfg.ai ? [] : cfg.device || [];

  const me = Account.me, account = [];
  if (me) {
    account.push([me.name, `Signed in as ${me.email}. Your projects are kept separately from anyone else’s in this browser.`, button('Sign out', 'linkish', () => { Account.signOut(); location.reload(); })]);
    const before = await Saved.signedOut().catch(() => []), mine = new Set((await Saved.all().catch(() => [])).map((r) => r.repo)), more = before.filter((r) => !mine.has(r.repo));
    if (more.length) account.push([`${plural(more.length, 'project')} from before you signed in`, more.slice(0, 3).map((r) => r.repo).join(', ') + (more.length > 3 ? '…' : ''), button('Add to my account', 'primary', async () => { for (const r of more) await Saved.put(await Saved.signedOutFull(r)); renderSaved(); renderSettings(); })]);
  } else account.push(['Sign in with your Google account', 'Keeps your projects apart from other people’s on a shared computer. Google tells this browser your name and email. We never receive or store them.', button('Continue with Google', 'primary', () => Account.signIn(cfg.google))]);
  const hub = Git.me, git = !Git.ready ? [] : [['GitHub', [hub
    ? [`Connected as ${hub.login}`, `The access stays in this browser and ends by itself ${new Intl.RelativeTimeFormat(undefined, { numeric: 'auto' }).format(Math.max(1, Math.round((hub.until - Date.now()) / 3600000)), 'hour')}.`, button('Disconnect', 'linkish', () => Git.disconnect()), (() => { const a = el('a', null, 'Choose which projects it may see'); a.href = Git.give(); a.target = '_blank'; a.rel = 'noopener'; return a; })()]
    : ['Connect your GitHub', 'Pick from your own projects, private ones too, and get the repairs as a pull request.', button('Connect', 'primary', () => connectGit())]]]];
  const mine = [...git, ...(APP.on ? [['Repairs', await putRows().catch(() => [])]] : cfg.google || me ? [['Account', account]] : [])];
  return [
    ...mine,
    ['Look', [
      ['Colours', 'You can also use the round button at the top.', pick('theme', [['ember', 'Black and orange'], ['paper', 'White and orange'], ['device', 'Match my device']], 'colours')],
      ['Text size', '', pick('textSize', [['small', 'Small'], ['normal', 'Normal'], ['large', 'Large']])],
      ['Headings', '', pick('headings', [['serif', 'Classic'], ['sans', 'Plain']])],
      ['Movement', 'Less movement turns off the ticker, drifting light and other effects.', pick('motion', [['full', 'Full'], ['less', 'Less']])],
      ['Opening animation', '', pick('opening', [['always', 'Every visit'], ['daily', 'Once a day'], ['never', 'Never']]), button('Play it now', 'linkish', () => { sessionStorage.setItem('helperbot-replay', '1'); location.hash = '#scan'; location.reload(); })],
      ['Tabs and switches', '', pick('glass', [['liquid', 'Frosted glass'], ['clear', 'Clear glass'], ['solid', 'Solid']])],
      ['Background', '', pick('backdrop', [['rich', 'Gradient and grain'], ['simple', 'Simple']])],
      ['Background grid', '', flip('grid')],
      ['Results start with', '', pick('order', [['steps', 'What to do now'], ['score', 'Only the score']], () => arrange())],
      ['Before and after graphs', 'Shown with every result.', flip('graphs', () => renderCompare())],
      ['Open all details under the results', 'The added files, how sure we are, and the full report.', flip('details', (on) => document.querySelectorAll('.folds>details').forEach((x) => { x.open = on; }))],
    ]],
    ['Scanning', [
      ['Where your projects run', 'Decides whether files for your own server, such as a firewall, are added.', pick('host', [['detect', 'Work it out'], ['managed', 'Hosting service'], ['own', 'My own server']])],
      ['Check the project type with me', 'Off: when it is clear what your project is, the scan goes on without asking.', { key: 'confirm', on: 'ask', off: 'auto' }],
      ['Hide low-priority to-dos', 'They stay in the report.', flip('hideLow', () => desk && renderTodo())],
      ['Tell me when a scan finishes', 'Shows a notification if you are in another tab.', flip('notify', async (on) => {
        if (!on) return;
        const ok = 'Notification' in window && (await Notification.requestPermission()) === 'granted';
        if (!ok) { Prefs.set('notify', false); say('settings-note', 'Your browser is blocking notifications for this site. Allow them there first.'); renderSettings(); }
      })],
    ]],
    ['Assistant', [
      ['Show the assistant with my results', '', flip('chat', (on) => document.querySelector('.desk').classList.toggle('solo', !on))],
      ...(models.length ? [
        ['AI on this device', 'The bigger one explains better but needs a stronger computer.', pick('model', [['auto', 'Choose for me'], ...models.map((m) => [m.name, `${m.name.replace(/^Qwen3\.5 /, '')} (${size(m.bytes)})`]), ['off', 'No AI']], () => { Local.on = false; if (desk) renderLocal(); })],
        ['Start the AI by itself', 'Only if you have already downloaded it.', flip('autoAI')],
        ['Downloaded AI files', '', button('Remove them', 'linkish quiet', async (e) => {
          const b = e.currentTarget, d = await Local.load();
          let n = 0;
          for (const m of models) if (d && (await d.has(m))) { await d.remove(m); n++; }
          Local.on = false;
          if (desk) renderLocal();
          b.textContent = n ? 'Removed' : 'There are none';
        })]] : []),
    ]],
    ['Saving and privacy', [
      ['Keep my projects', cfg.storage === 'server' ? 'Saved in this server’s own database.' : 'In this browser, and in your folder if you chose one under Projects. Never with us.', flip('keep', () => drawFolder())],
      ['Keep my chats', 'With each project.', flip('keepChats')],
      ['Save downloads to my folder', 'The repaired copy goes straight there after each scan.', flip('zips')],
      ...(APP.on || Mine.can() ? [] : [['Delete our copy straight away', 'As soon as your files are in your folder. Otherwise it is deleted after about an hour.', flip('dropCopy')]]),
      ['Backup', 'One file with all of your projects.', button('Download', 'linkish', exportAll), button('Add from a backup', 'linkish', importAll)],
      ['Space used in this browser', 'The downloads of your last projects, 300 MB at most, and older versions that were read from GitHub. Your projects and chats stay when you free it up.', (() => {
        const t = el('span', 'used');
        t.count = () => Saved.files.used().then((u) => { t.textContent = u.bytes || u.versions ? `${size(u.bytes)}${u.versions ? ` and ${plural(u.versions, 'older version')}` : ''}` : 'Nothing'; }).catch(() => {});
        t.count();
        return t;
      })(), button('Free up', 'linkish', async (e) => {
        const b = e.currentTarget;
        b.disabled = true;
        await Saved.files.clear().catch(() => {});
        b.textContent = 'Done';
        document.querySelector('.used').count();
      })],
      ['Delete everything here', 'Projects, chats and settings in this browser. Files in your own folder stay.', button('Delete', 'linkish danger', async (e) => {
        const b = e.currentTarget;
        if (b.dataset.sure !== '1') { b.dataset.sure = '1'; b.textContent = 'Really delete everything?'; setTimeout(() => { b.dataset.sure = ''; b.textContent = 'Delete'; }, 5000); return; }
        await Saved.wipe();
        Prefs.reset();
        Account.signOut();
        Git.disconnect();
        location.hash = '#scan';
        location.reload();
      })],
    ]],
    ['About', [...(cfg.app ? [[`Version ${cfg.app.version}`, 'The app doesn’t look for updates by itself.', (() => { const a = el('a', null, 'Look for a newer one'); a.href = cfg.download.page; a.target = '_blank'; a.rel = 'noopener noreferrer'; return a; })()]] : []), ['Open source', 'Read the code, check these promises, or run your own copy.', (() => { const a = el('a', null, 'View on GitHub'); a.href = 'https://github.com/forstudies506-pixel/Helper-bot'; a.target = '_blank'; a.rel = 'noopener noreferrer'; return a; })()]]],
  ];
}

// Any change to the look can be taken back in one click.
const undoable = (name, key, was, then) => undoBar(`${name} changed.`, (e) => { if (key === 'theme') changeColours(was, e); else { Prefs.set(key, was); if (typeof then === 'function') then(was); renderSettings(); } });

let undoTimer = 0;
function undoBar(text, back) {
  const bar = $('undo'), b = bar.querySelector('button');
  bar.querySelector('span').textContent = text;
  bar.classList.remove('hidden');
  b.onclick = (e) => { bar.classList.add('hidden'); back(e); };
  clearTimeout(undoTimer);
  undoTimer = setTimeout(() => bar.classList.add('hidden'), 9000);
}

let settingsTurn = 0;
async function renderSettings() {
  const turn = ++settingsTurn, groups = await settingsList();
  if (turn !== settingsTurn) return;
  const focus = document.activeElement && document.activeElement.id;
  $('settings-list').replaceChildren(...groups.map(([title, rows]) => {
    const g = el('section', 'set');
    g.append(el('h2', null, title));
    rows.forEach(([name, why, ...controls]) => {
      const row = el('div', 'set-row'), text = el('div', 'set-text'), side = el('div', 'set-side');
      const id = 'set-' + (controls[0] && controls[0].key ? controls[0].key : name.toLowerCase().replace(/\W+/g, '-'));
      const label = el('div', 'set-name', name);
      label.id = id + '-name';
      text.append(label);
      if (why) text.append(el('div', 'set-why', why));
      controls.filter(Boolean).forEach((c) => {
        if (c instanceof Element) return side.append(c);
        if (c.choices) {
          const box = el('div', 'choice');
          box.setAttribute('role', 'radiogroup');
          box.setAttribute('aria-labelledby', label.id);
          c.choices.forEach(([value, t]) => {
            const l = el('label'), r = el('input');
            r.type = 'radio'; r.name = id; r.id = `${id}-${value}`; r.value = value; r.checked = Prefs.get(c.key) === value;
            let from = null;
            l.addEventListener('click', (e) => { if (e.clientX) from = { clientX: e.clientX, clientY: e.clientY }; });
            r.addEventListener('change', () => {
              if (title === 'Look') undoable(name, c.key, Prefs.get(c.key), c.then);
              slide(box, l);
              if (c.then === 'colours') return changeColours(value, { ...from, currentTarget: l });
              Prefs.set(c.key, value);
              if (c.then) c.then(value);
            });
            l.append(r, el('span', null, t));
            box.append(l);
          });
          pill(box, () => (box.querySelector('input:checked') || {}).parentElement);
          return side.append(box);
        }
        const s = el('input', 'switch-in');
        s.type = 'checkbox'; s.id = id; s.setAttribute('role', 'switch'); s.setAttribute('aria-labelledby', label.id);
        s.checked = c.on ? Prefs.get(c.key) === c.on : Prefs.get(c.key);
        s.addEventListener('change', () => { if (title === 'Look') undoable(name, c.key, Prefs.get(c.key), c.then); Prefs.set(c.key, c.on ? (s.checked ? c.on : c.off) : s.checked); if (c.then) c.then(s.checked); });
        side.append(s);
        knob(s);
      });
      row.append(text, side);
      g.append(row);
    });
    return g;
  }));
  if (focus && $(focus)) $(focus).focus({ preventScroll: true });
}

/* ---- account button at the top ---- */
async function drawAccount() {
  const cfg = await Saved.config(), b = $('account'), me = Account.me;
  b.classList.toggle('hidden', !me && !cfg.google);
  b.classList.toggle('in', !!me);
  b.textContent = me ? (me.name.trim()[0] || '?').toUpperCase() : 'Sign in';
  b.setAttribute('aria-label', me ? `Your account: ${me.email}` : 'Sign in with Google');
  b.onclick = () => (me ? (location.hash = '#settings') : Account.signIn(cfg.google));
}

showView(true);
pill(document.querySelector('.tabs'), () => document.querySelector('.tabs [aria-current]'));
if (Account.problem) say('settings-note', Account.problem);
// The opening scene waits for this.
window.helperbotReady = (async () => {
  const cfg = await Saved.config();
  Git.setup(cfg.github, () => { drawGit(); renderSettings(); });
  if (cfg.app) beTheApp(); else {
    if (cfg.download) drawGetApp(cfg);
    if (Mine.can()) {
      urlInput.addEventListener('focus', () => Mine.warm(), { once: true });
      $('hint').textContent = 'Free, no account. All the work happens on this device: your project comes straight from GitHub, and we don’t get to see it.';
      $('how-keep-t').textContent = 'Nobody else sees your code.';
      $('how-keep').textContent = 'All the work happens in your own browser. Nothing of your project is sent to us.';
    }
  }
  drawGit();
  await Promise.all([drawAccount(), renderSettings()]);
  await renderSaved();
  Folder.init().then(renderSaved);
  Screen.restore().catch(() => {});
})();

/* ---- updates ---- */
// A page left open doesn't know the site has changed, so ask when the visitor comes back to it.
let asked = Date.now();
document.addEventListener('visibilitychange', async () => {
  if (document.hidden || Date.now() - asked < 300000) return;
  asked = Date.now();
  if (APP.on) return;
  const v = await fetch('/api/config').then((r) => r.json()).then((c) => c.version).catch(() => null);
  if (v && v !== document.documentElement.dataset.version) $('update').classList.remove('hidden');
});
$('update').querySelector('button').addEventListener('click', () => location.reload());

// Check the frame rate once the opening is over and the page is quiet.
(async () => {
  await window.helperbotReady.catch(() => {});
  while (document.getElementById('intro')) await new Promise((r) => setTimeout(r, 500));
  setTimeout(() => Pace.tune(), 1500);
})();

// A soft edge appears under the bar only while something is passing beneath it.
const bar = document.querySelector('.top'), mark = el('i');
mark.className = 'unseen';
document.body.prepend(mark);
new IntersectionObserver(([e]) => bar.classList.toggle('over', !e.isIntersecting), { rootMargin: '-0px' }).observe(mark);
