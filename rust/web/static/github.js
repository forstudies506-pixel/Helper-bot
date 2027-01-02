'use strict';
/* ---- the visitor's own engine, and their own GitHub ----
   `Mine` runs a scan in this browser: a worker fetches the project from GitHub and does all the work (engine.js).
   `Git` is the connection to the visitor's GitHub. The key GitHub gives out stays in this browser. */

// Take a link the way people copy it. The same rules as parse_url in web.rs.
function readLink(raw) {
  raw = raw.trim().replace(/[/.,]+$/, '');
  const at = raw.match(/^(?:https?:\/\/)?(?:www\.)?github\.com\/|^(?:ssh:\/\/)?git@github\.com[:/]/i);
  if (!at && (raw.match(/\//g) || []).length !== 1) return null;
  const rest = raw.slice(at ? at[0].length : 0).split(/[?#]/)[0].replace(/\/+$/, '');
  const m = rest.match(/^([A-Za-z0-9][A-Za-z0-9-]{0,38})\/([A-Za-z0-9._-]{1,100}?)(?:\.git)?(?:\/tree\/([A-Za-z0-9._/-]{1,200})|\/(?!tree(?:\/|$))\S*)?$/);
  if (!m || m[2] === '.' || m[2] === '..' || ['features', 'topics', 'settings', 'orgs', 'sponsors', 'marketplace', 'collections', 'apps', 'about', 'login', 'search'].includes(m[1])) return null;
  if (m[3] && (/^[-/]|\.\.|\.lock$/.test(m[3]))) return null;
  return { owner: m[1], repo: m[2], ref: m[3] };
}
function wrongLink(raw) {
  const t = raw.toLowerCase();
  if (/gitlab\.|bitbucket\.|codeberg\.|sourcehut\./.test(t)) return 'Only GitHub links work here. With the app you can use any project that is in a folder on your computer.';
  if (t.includes('gist.github.com')) return 'That is a gist, a single file. Paste the link of a whole project, like https://github.com/owner/project';
  if (t.includes('github.com')) return 'That link isn’t the front page of a project. It should look like https://github.com/owner/project';
  return 'That isn’t a GitHub link. Open your project on GitHub and copy its address. It looks like https://github.com/owner/project';
}

/* ---- a scan in this browser ---- */
const Mine = (() => {
  const STAGES = [['clone', 'Copy the repository'], ['leaks', 'Search for exposed keys and data'], ['profile', 'Work out what the project is'], ['map', 'Map its weak spots'], ['harden', 'Repair and protect'], ['verify', 'Check that everything still works'], ['package', 'Pack the download']].map(([id, label]) => ({ id, label }));
  const VERSION = document.documentElement.dataset.version || '';
  let job = null, urls = [], warm = false;
  const link = (blob) => { const u = URL.createObjectURL(blob); urls.push(u); return u; };
  const free = () => { urls.forEach((u) => URL.revokeObjectURL(u)); urls = []; };
  const counted = { list: (c) => `Listing the older versions: ${c.got.toLocaleString()} so far.`, files: (c) => `Getting your files from GitHub: ${c.got.toLocaleString()} of ${c.of.toLocaleString()}.`, commits: (c) => `Reading older versions: ${c.got.toLocaleString()} of ${c.of.toLocaleString()}.` };
  // What the page shows for finished files, from this scan or an earlier one.
  const files = (f) => { free(); return { download: link(f.zip), download_applied: f.applied ? link(f.applied) : undefined, names: [f.applied ? f.name.replace(/-helperbot\.zip$/, '-helperbot-added-files.zip') : f.name, f.name.replace(/-helperbot\.zip$/, '-helperbot-applied.zip')], files: f }; };
  function heard(me, m) {
    if (me !== job) return;
    if (m.stage) me.stage = m.stage;
    if (m.live) me.live[m.live[0]] = m.live[1];
    if (m.count) me.count = { text: counted[m.count[0]](m.count[1]), long: m.count[0] === 'commits' && m.count[1].of - m.count[1].got > 200 };
    if (m.project) { me.project = m.project; me.repo = m.project.repo; }
    if (m.page !== undefined) me.page = m.page;
    if (m.detection) Object.assign(me, { detection: m.detection, status: 'awaiting_profile', stage: 'profile', count: null });
    if (m.error) { me.status = 'error'; me.error = m.error; me.worker.terminate(); }
    if (m.done) {
      const d = m.done;
      Object.assign(me, { status: 'done', stage: 'package', result: d.result }, files({ repo: d.result.repo, at: Date.now(), name: d.name, zip: d.zip, applied: d.applied, changes: d.changes, modes: d.modes, base: me.project }));
      // Everything the work needed goes back to the computer right away.
      me.worker.terminate();
    }
  }
  return {
    // Old browsers, and those that keep programs off pages, can still use our server.
    can: () => typeof WebAssembly === 'object' && !!WebAssembly.compileStreaming && typeof Worker === 'function',
    is: (id) => /^own-/.test(id || ''),
    // Fetch the engine while the visitor is still pasting the link.
    warm() { if (!warm && this.can()) { warm = true; fetch('/static/engine.wasm?v=' + VERSION).then((r) => r.arrayBuffer()).catch(() => { warm = false; }); } },
    start(link) {
      this.stop();
      const me = { id: 'own-' + Date.now().toString(36), repo: `${link.owner}/${link.repo}`, status: 'running', stage: 'clone', live: {}, worker: new Worker('/static/engine.js?v=' + VERSION) };
      me.worker.onmessage = ({ data }) => heard(me, data);
      me.worker.onerror = (e) => { e.preventDefault(); heard(me, { error: { text: 'This browser couldn’t start the engine.', kind: 'broke' } }); };
      me.worker.postMessage({ ...link, token: Git.token });
      job = me;
      return { id: me.id, repo: me.repo };
    },
    stop() { if (job && job.worker) job.worker.terminate(); if (job && job.status !== 'done') job = null; },
    enough() { if (job) { job.worker.postMessage({ enough: true }); job.count = null; } },
    page: (id) => (job && job.id === id ? job.page : ''),
    // The same answers the server would give (status() in web.rs).
    answer(path, body) {
      const [, id, what] = path.match(/^\/api\/jobs\/(own-\w+)(?:\/(\w+))?/);
      if (!job || job.id !== id) throw Object.assign(new Error('This scan is over. Start it again.'), { status: 404 });
      if (what === 'profile') { job.status = 'running'; job.stage = 'map'; job.worker.postMessage(body); return { ok: true }; }
      const { status, stage, live, detection, result, download, download_applied, names, files: f, count, repo } = job;
      return { id, repo, status, stage, stages: STAGES, live, count, ...(job.error ? { error: job.error.text, kind: job.project && job.project.secret && job.error.kind !== 'signin' ? '' : job.error.kind } : {}), ...(status === 'awaiting_profile' ? { detection } : {}), ...(status === 'done' ? { result, download, download_applied, names, files: f } : {}) };
    },
    files,
  };
})();

/* ---- the visitor's GitHub ---- */
const Git = (() => {
  const KEY = 'helperbot-github', HOME = 'https://api.github.com';
  let me = null, app = null, list = null;
  const load = () => { try { const v = JSON.parse(localStorage.getItem(KEY)); return v && typeof v.token === 'string' && v.until > Date.now() ? v : null; } catch { return null; } };
  const save = (v) => { me = v; list = null; try { if (v) localStorage.setItem(KEY, JSON.stringify(v)); else localStorage.removeItem(KEY); } catch { /* kept until the page closes */ } };
  me = load();
  async function ask(path, body) {
    let r;
    try { r = await fetch(HOME + path, { method: body ? 'POST' : 'GET', headers: { Accept: 'application/vnd.github+json', Authorization: 'Bearer ' + me.token, ...(body ? { 'Content-Type': 'application/json' } : {}) }, body: body && JSON.stringify(body), credentials: 'omit', referrerPolicy: 'no-referrer' }); } catch { throw new Error('GitHub can’t be reached. Check your internet and try again.'); }
    if (r.status === 401) { save(null); changed(); throw new Error('Your connection to GitHub has ended. Connect it again.'); }
    const v = await r.json().catch(() => ({}));
    if (!r.ok) throw Object.assign(new Error(`GitHub said no: ${v.message || r.status}.`), { status: r.status });
    return v;
  }
  async function pages(path, from) { const all = []; for (let p = 1; p <= 10; p++) { const v = await ask(`${path}${path.includes('?') ? '&' : '?'}per_page=100&page=${p}`), l = from ? v[from] : v; all.push(...l); if (l.length < 100) break; } return all; }
  let changed = () => {};
  return {
    get me() { if (me && me.until <= Date.now()) save(null); return me; },
    get token() { return this.me ? this.me.token : ''; },
    get ready() { return !!app; },
    setup(config, then) { app = config || null; changed = then; if (!app) save(null); },
    // GitHub shows the visitor a short code, they type it in there, and only then does this browser get a key.
    async connect(show, stopped) {
      const c = await api('/api/github/code', {});
      show(c);
      let every = Math.max(1, c.interval || 5) * 1000;
      for (const end = Date.now() + (c.expires_in || 900) * 1000; Date.now() < end && !stopped();) {
        await new Promise((ok) => setTimeout(ok, every));
        if (stopped()) return false;
        const t = await api('/api/github/token', { device_code: c.device_code }).catch((e) => ({ error: 'authorization_pending', problem: e }));
        if (t.error === 'slow_down') every += 5000;
        else if (t.error === 'access_denied') throw new Error('You said no on GitHub, so nothing was connected.');
        else if (t.error && t.error !== 'authorization_pending') throw new Error('The code is no longer valid. Start again to get a new one.');
        if (t.access_token) {
          save({ token: t.access_token, login: '', name: '', until: Date.now() + Math.min(t.expires_in || 28800, 28800) * 1000 - 60000 });
          const who = await ask('/user');
          save({ ...me, login: who.login, name: who.name || who.login });
          changed();
          return true;
        }
      }
      if (!stopped()) throw new Error('The code is no longer valid. Start again to get a new one.');
      return false;
    },
    disconnect() { save(null); changed(); },
    // Every project this person could pick, the last one they worked on first.
    async projects() {
      if (list) return list;
      const all = new Map(), add = (rs) => rs.forEach((r) => all.set(r.full_name, { name: r.full_name, secret: r.private, at: Date.parse(r.pushed_at) || 0, mine: !!(r.permissions && r.permissions.push) }));
      const [open, given] = await Promise.all([pages('/user/repos?sort=pushed&affiliation=owner,collaborator,organization_member').catch(() => []), pages('/user/installations', 'installations').catch(() => [])]);
      add(open);
      for (const g of given) add(await pages(`/user/installations/${g.id}/repositories`, 'repositories').catch(() => []));
      if (!all.size) add(await pages(`/users/${me.login}/repos?sort=pushed`));
      return (list = [...all.values()].sort((a, b) => b.at - a.at));
    },
    forget() { list = null; },
    // Where the visitor chooses which private projects we may see.
    give: () => `https://github.com/apps/${app.app}/installations/new`,
    // The repairs as a new branch and a pull request. The project itself only changes when they accept it there.
    async send(f) {
      const [owner, repo] = f.repo.split('/'), home = `/repos/${owner}/${repo}`, paths = Object.keys(f.changes), flow = (p) => p.startsWith('.github/workflows/');
      const no = (e) => { if (e.status === 403 || e.status === 404) throw Object.assign(new Error('Helper Bot isn’t allowed to write to this project yet.'), { access: true }); throw e; };
      const base = await ask(`${home}/git/commits/${f.base.sha}`).catch(no);
      const tree = (ps) => ask(`${home}/git/trees`, { base_tree: base.tree.sha, tree: ps.map((path) => ({ path, mode: (f.modes || {})[path] || '100644', type: 'blob', content: f.changes[path] })) });
      // Files that run on GitHub itself need a permission of their own, which someone may not have given.
      let left = [], t;
      try { t = await tree(paths); } catch (e) { left = paths.filter(flow); if (!left.length || left.length === paths.length || (e.status !== 403 && e.status !== 404)) no(e); t = await tree(paths.filter((p) => !flow(p))).catch(no); }
      const title = 'Security repairs by Helper Bot';
      const c = await ask(`${home}/git/commits`, { message: title, tree: t.sha, parents: [f.base.sha] }).catch(no);
      let branch = '';
      for (let n = 1; !branch && n < 50; n++) { const name = 'helper-bot-repairs' + (n > 1 ? '-' + n : ''); try { await ask(`${home}/git/refs`, { ref: 'refs/heads/' + name, sha: c.sha }); branch = name; } catch (e) { if (e.status !== 422) no(e); } }
      const r = await ask(`${home}/pulls`, { title, head: branch, base: f.base.branch, body: f.about || '' }).catch(no);
      return { url: /^https:\/\/github\.com\//.test(r.html_url) ? r.html_url : `https://github.com/${owner}/${repo}/pulls`, number: r.number, branch, left };
    },
  };
})();

/* ---- connecting, and picking a project ---- */
// Opens the small window with the code. `then` runs once GitHub is connected.
async function connectGit(then) {
  const box = $('connect'), go = $('connect-go'), say = $('connect-say'), first = say.dataset.first || (say.dataset.first = say.textContent);
  let over = false, code = null;
  $('connect-code').textContent = '…';
  go.disabled = true;
  say.textContent = first;
  box.onclose = () => { over = true; };
  $('connect-stop').onclick = () => box.close();
  go.onclick = async () => {
    let copied = true;
    try { await navigator.clipboard.writeText(code.user_code); } catch { copied = false; }
    window.open(code.verification_uri, '_blank', 'noopener');
    say.textContent = `${copied ? 'The code is copied. Paste' : 'Type'} it in on the GitHub page that opened, then come back here. This window closes by itself.`;
    go.textContent = 'Open GitHub again';
  };
  go.textContent = 'Copy the code and open GitHub';
  box.showModal();
  try {
    const done = await Git.connect((c) => { code = c; $('connect-code').textContent = c.user_code; go.disabled = !/^https:\/\/github\.com\//.test(c.verification_uri); go.focus(); }, () => over);
    if (!done) return;
    box.close();
    if (then) then();
  } catch (e) { if (!over) { say.textContent = e.message; go.disabled = false; go.textContent = 'Get a new code'; go.onclick = () => { box.close(); connectGit(then); }; } }
}

// Under the form: a button to connect, or the visitor's own projects to pick from.
let showAll = false;
async function drawGit() {
  const box = $('git'), me = Git.me;
  box.classList.toggle('hidden', !Git.ready);
  if (!Git.ready) return;
  if (!me) {
    return box.replaceChildren(button('Connect my GitHub', 'primary plain', () => connectGit()), el('p', 'hint', 'Then you pick from a list instead of pasting links, private projects too.'));
  }
  const head = el('div', 'git-head'), list = el('ul'), find = el('input', 'glass'), more = el('p', 'hint');
  head.append(el('h2', null, 'Your projects'), button('Disconnect', 'linkish quiet', () => Git.disconnect()));
  find.type = 'search'; find.placeholder = 'Find one'; find.setAttribute('aria-label', 'Find one of your projects');
  box.replaceChildren(head, el('p', 'hint', 'Getting the list from GitHub…'));
  let all = [];
  try { all = await Git.projects(); } catch (e) { if (Git.me) box.replaceChildren(head, el('p', 'hint', e.message), button('Try again', 'linkish', drawGit)); return; }
  if (Git.me !== me) return;
  const draw = () => {
    const word = find.value.trim().toLowerCase(), hits = all.filter((p) => p.name.toLowerCase().includes(word)), some = word || showAll ? hits.slice(0, 60) : hits.slice(0, 5);
    list.replaceChildren(...some.map((p) => {
      const li = el('li'), b = button(p.name.startsWith(me.login + '/') ? p.name.slice(me.login.length + 1) : p.name, 'linkish ttl', () => startScan('https://github.com/' + p.name));
      b.setAttribute('aria-label', 'Scan ' + p.name);
      li.append(b, el('span', 'where', `${p.secret ? 'private, ' : ''}changed ${ago(p.at)}`));
      return li;
    }));
    if (!hits.length) list.append(el('li', 'where', word ? 'None of your projects has that in its name.' : 'No projects found.'));
    if (hits.length > some.length) { const li = el('li'); li.append(button(`Show all ${hits.length}`, 'linkish', () => { showAll = true; draw(); })); list.append(li); }
  };
  find.addEventListener('input', draw);
  draw();
  const give = el('a', null, 'Choose which ones Helper Bot may see');
  give.href = Git.give(); give.target = '_blank'; give.rel = 'noopener';
  more.append('A private project is missing? ', give, ', then ', button('load the list again', 'linkish', () => { Git.forget(); drawGit(); }), '.');
  box.replaceChildren(head, ...(all.length > 5 ? [find] : []), list, more);
}
