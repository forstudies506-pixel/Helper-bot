'use strict';
// Helper Bot's whole engine, in the visitor's own browser. This runs as a worker, so the page stays smooth, and
// everything it used is given back the moment it ends. The project comes straight from GitHub to this computer; no
// server of ours sees it. The engine itself is the same Rust code that the app runs (rust/browser).

/* ---- a small file system in memory ---- */
const text = new TextDecoder(), bytes = new TextEncoder();
const dir = () => ({ kids: new Map() });
const isDir = (n) => !!n && !!n.kids;
const NO = { badf: 8, exist: 20, inval: 28, isdir: 31, noent: 44, notdir: 54, notempty: 55, notsup: 58 };

class Disk {
  constructor() { this.root = dir(); }
  walk(path, from = this.root) {
    let at = from;
    for (const p of path.split('/')) { if (!p || p === '.') continue; if (!isDir(at)) return null; at = at.kids.get(p); if (!at) return null; }
    return at;
  }
  // The folder something is in, and its own name there.
  split(path, from = this.root) {
    const parts = path.split('/').filter((p) => p && p !== '.'), name = parts.pop();
    return [this.walk(parts.join('/'), from), name];
  }
  put(path, data) {
    let at = this.root;
    const parts = path.split('/').filter(Boolean), name = parts.pop();
    for (const p of parts) { if (!at.kids.has(p)) at.kids.set(p, dir()); at = at.kids.get(p); if (!isDir(at)) return false; }
    at.kids.set(name, { data, size: data.length });
    return true;
  }
  get(path) { const n = this.walk(path); return n && !isDir(n) ? n.data.subarray(0, n.size) : null; }
  json(path) { const d = this.get(path); return d ? JSON.parse(text.decode(d)) : null; }
  drop(path) { const [d, n] = this.split(path); if (isDir(d)) d.kids.delete(n); }
}

const same = (a, b) => { if (a.size !== b.size) return false; for (let i = 0; i < a.size; i++) if (a.data[i] !== b.data[i]) return false; return true; };

// The few things a program asks its system for, answered from that memory.
function system(disk, env, out, name) {
  let mem = null, view = null;
  const V = () => { if (!view || view.buffer !== mem.buffer) view = new DataView(mem.buffer); return view; };
  const B = (p, n) => new Uint8Array(mem.buffer, p, n);
  const S = (p, n) => text.decode(B(p, n));
  const fds = [{ tty: 1 }, { tty: 1 }, { tty: 1 }, { node: disk.root, pos: 0n }];
  const stat = (p, n) => { const v = V(); B(p, 64).fill(0); v.setUint8(p + 16, isDir(n) ? 3 : 4); v.setBigUint64(p + 24, 1n, true); v.setBigUint64(p + 32, BigInt(isDir(n) ? 0 : n.size), true); return 0; };
  const pairs = Object.entries(env).map(([k, v]) => bytes.encode(`${k}=${v}\0`));
  const each = (iovs, n, run) => { const v = V(); let sum = 0; for (let i = 0; i < n; i++) { const p = v.getUint32(iovs + i * 8, true), len = v.getUint32(iovs + i * 8 + 4, true), did = run(p, len); sum += did; if (did < len) break; } return sum; };
  const wasi = {
    environ_sizes_get(n, size) { V().setUint32(n, pairs.length, true); V().setUint32(size, pairs.reduce((a, b) => a + b.length, 0), true); return 0; },
    environ_get(list, at) { pairs.forEach((b, i) => { V().setUint32(list + i * 4, at, true); B(at, b.length).set(b); at += b.length; }); return 0; },
    clock_time_get(id, _, p) { V().setBigUint64(p, BigInt(Math.round((id === 0 ? Date.now() : performance.now()) * 1000)) * 1000n, true); return 0; },
    random_get(p, n) { for (let i = 0; i < n; i += 65536) crypto.getRandomValues(B(p + i, Math.min(65536, n - i))); return 0; },
    proc_exit(code) { throw new Error('The engine stopped: ' + code); },
    fd_prestat_get(fd, p) { if (fd !== 3) return NO.badf; V().setUint32(p, 0, true); V().setUint32(p + 4, 1, true); return 0; },
    fd_prestat_dir_name(fd, p) { if (fd !== 3) return NO.badf; B(p, 1)[0] = 47; return 0; },
    fd_fdstat_get(fd, p) { const f = fds[fd]; if (!f) return NO.badf; B(p, 24).fill(0); V().setUint8(p, f.tty ? 2 : isDir(f.node) ? 3 : 4); V().setBigUint64(p + 8, ~0n & 0xffffffffffffffffn, true); V().setBigUint64(p + 16, 0xffffffffffffffffn, true); return 0; },
    fd_filestat_get(fd, p) { const f = fds[fd]; return !f ? NO.badf : f.tty ? stat(p, { size: 0 }) : stat(p, f.node); },
    fd_close(fd) {
      const f = fds[fd];
      if (!f) return NO.badf;
      fds[fd] = null;
      // A copy that turned out the same as the original shares its memory.
      if (f.wrote && f.twin && same(f.twin, f.node)) f.node.data = f.twin.data;
      else if (f.wrote && f.node.data.length > f.node.size * 1.2 + 1024) f.node.data = f.node.data.slice(0, f.node.size);
      return 0;
    },
    fd_read(fd, iovs, n, p) {
      const f = fds[fd];
      if (!f) return NO.badf;
      if (f.tty) { V().setUint32(p, 0, true); return 0; }
      if (isDir(f.node)) return NO.isdir;
      const sum = each(iovs, n, (at, len) => { const from = Number(f.pos), k = Math.max(0, Math.min(len, f.node.size - from)); if (k) B(at, k).set(f.node.data.subarray(from, from + k)); f.pos += BigInt(k); return k; });
      V().setUint32(p, sum, true);
      return 0;
    },
    fd_write(fd, iovs, n, p) {
      const f = fds[fd];
      if (!f) return NO.badf;
      const sum = each(iovs, n, (at, len) => {
        if (f.tty) { out(S(at, len)); return len; }
        const from = f.append ? f.node.size : Number(f.pos), end = from + len;
        // Memory that is shared with the original is never written to.
        if (end > f.node.data.length || f.node.shared) { const more = new Uint8Array(Math.max(end, Math.min(f.node.data.length * 2, end + (8 << 20)))); more.set(f.node.data.subarray(0, f.node.size)); f.node.data = more; f.node.shared = false; }
        f.node.data.set(B(at, len), from);
        f.node.size = Math.max(f.node.size, end);
        f.pos = BigInt(end);
        f.wrote = true;
        return len;
      });
      V().setUint32(p, sum, true);
      return 0;
    },
    fd_seek(fd, off, whence, p) {
      const f = fds[fd];
      if (!f || f.tty) return NO.badf;
      const to = off + (whence === 1 ? f.pos : whence === 2 ? BigInt(f.node.size) : 0n);
      if (to < 0n) return NO.inval;
      f.pos = to;
      V().setBigUint64(p, to, true);
      return 0;
    },
    fd_readdir(fd, p, len, cookie, used) {
      const f = fds[fd];
      if (!f) return NO.badf;
      if (!isDir(f.node)) return NO.notdir;
      // Names are listed as they were when reading began, even if files come and go meanwhile.
      if (cookie === 0n || !f.names) f.names = [...f.node.kids].map(([n, k]) => [bytes.encode(n), isDir(k) ? 3 : 4]);
      let at = 0;
      for (let i = Number(cookie); i < f.names.length && at < len; i++) {
        const [n, kind] = f.names[i], e = new Uint8Array(24 + n.length), v = new DataView(e.buffer);
        v.setBigUint64(0, BigInt(i + 1), true); v.setBigUint64(8, BigInt(i + 1), true); v.setUint32(16, n.length, true); v.setUint8(20, kind);
        e.set(n, 24);
        const k = Math.min(e.length, len - at);
        B(p + at, k).set(e.subarray(0, k));
        at += k;
      }
      V().setUint32(used, at, true);
      return 0;
    },
    path_filestat_get(fd, _, p, n, to) { const f = fds[fd], node = f && disk.walk(S(p, n), f.node); return !f ? NO.badf : node ? stat(to, node) : NO.noent; },
    path_create_directory(fd, p, n) {
      const [d, name] = disk.split(S(p, n), fds[fd].node);
      if (!isDir(d)) return NO.noent;
      if (!name || d.kids.has(name)) return NO.exist;
      d.kids.set(name, dir());
      return 0;
    },
    path_remove_directory(fd, p, n) { const [d, name] = disk.split(S(p, n), fds[fd].node), k = isDir(d) && d.kids.get(name); if (!k) return NO.noent; if (!isDir(k)) return NO.notdir; if (k.kids.size) return NO.notempty; d.kids.delete(name); return 0; },
    path_unlink_file(fd, p, n) { const [d, name] = disk.split(S(p, n), fds[fd].node), k = isDir(d) && d.kids.get(name); if (!k) return NO.noent; if (isDir(k)) return NO.isdir; d.kids.delete(name); return 0; },
    path_open(fd, _, p, n, how, rights, __, flags, to) {
      const from = fds[fd];
      if (!from) return NO.badf;
      const path = S(p, n), [d, name] = disk.split(path, from.node);
      let node = name ? (isDir(d) ? d.kids.get(name) : null) : d;
      if (node && how & 4) return NO.exist;
      if (!node) { if (!(how & 1)) return NO.noent; if (!isDir(d)) return NO.noent; node = { data: new Uint8Array(0), size: 0 }; d.kids.set(name, node); } else if (how & 2 && !isDir(node)) return NO.notdir;
      if (how & 8 && !isDir(node)) { node.data = new Uint8Array(0); node.size = 0; }
      const full = '/' + path.replace(/^\/+/, ''), m = full.match(/^\/w\/out\/(.+)$/);
      const f = { node, pos: 0n, append: !!(flags & 1), twin: m && !isDir(node) ? disk.walk(`/w/src/${name}/${m[1]}`) : null };
      if (f.twin === node || isDir(f.twin)) f.twin = null;
      // About to be changed while it shares memory with the original: give it its own first.
      if (!isDir(node) && f.twin && f.twin.data === node.data && node.size) node.shared = true;
      let k = fds.indexOf(null);
      if (k < 0) k = fds.length;
      fds[k] = f;
      V().setUint32(to, k, true);
      return 0;
    },
  };
  return { wasi, bind: (m) => { mem = m; }, string: S };
}

/* ---- the engine ---- */
class Engine {
  constructor(module, disk, name, tell, env = {}) { Object.assign(this, { module, disk, name, tell, env }); }
  async start() {
    const s = system(this.disk, this.env, (t) => this.env.DEBUG && console.log(t), this.name);
    const page = {
      show: (p, n) => { const [what, v] = JSON.parse(s.string(p, n)); this.tell(what, v); },
      fetch: (p, n) => { const b = library(s.string(p, n)); if (b) this.disk.put('/w/fetched', b); return b ? 1 : 0; },
    };
    const { exports } = await WebAssembly.instantiate(this.module, { page, wasi_snapshot_preview1: s.wasi });
    s.bind(exports.memory);
    this.exports = exports;
    if (exports._initialize) exports._initialize();
    return this;
  }
  step(n, ask = {}) {
    this.disk.put('/w/ask.json', bytes.encode(JSON.stringify(ask)));
    const bad = this.exports.step(n), said = this.disk.json('/w/answer.json');
    if (bad) throw Object.assign(new Error((said && said.error) || 'Something went wrong while working on this project.'), { told: true });
    return said;
  }
  get memory() { return this.exports.memory.buffer.byteLength; }
}

// A public library file, to work out its fingerprint. Workers may wait for an answer, which keeps the engine simple.
function library(url) {
  try {
    const r = new XMLHttpRequest();
    r.open('GET', url, false);
    r.responseType = 'arraybuffer';
    r.send();
    return r.status === 200 && /javascript|ecmascript|css/i.test(r.getResponseHeader('content-type') || '') ? new Uint8Array(r.response) : null;
  } catch { return null; }
}

/* ---- from looking to the finished downloads ---- */
async function look(e, q, feed, show = () => {}) {
  const first = e.step(1, q), page = first.page ? text.decode(e.disk.get('/w/page.html')) : '';
  show(page, first.clone);
  await pause(0);
  e.step(8);
  const history = await feed((chunk, branches) => { e.disk.put('/w/log', chunk); const { closed } = e.step(2, { branches }); e.disk.drop('/w/log'); return closed; }, (f, b) => { if (b) e.disk.put('/w/old', b); e.step(3, { ...f, had: !!b }); e.disk.drop('/w/old'); });
  return { page, ...e.step(4, { history }) };
}
function repair(e, profile, host) {
  e.step(5, { profile, host });
  const r = e.step(6);
  return { ...r, zip: e.disk.get(r.zip), applied: r.applied ? e.disk.get(r.applied) : null };
}
// If the engine gives up on something unusual in a project, a fresh one does the repairs without the slowest check.
async function repairSafely(e, kept, profile, host) {
  try { return repair(e, profile, host); } catch (x) {
    if (x.told) throw x;
    for (const n of ['out', 'out2', 'ask.json', 'answer.json']) e.disk.drop('/w/' + n);
    const again = await new Engine(e.module, e.disk, e.name, e.tell, { ...e.env, HELPERBOT_TRACE_SECONDS: '0' }).start();
    again.step(7, kept);
    return repair(again, profile, host);
  }
}

/* ---- fetching from GitHub, straight to this computer ---- */
const API = 'https://api.github.com', RAW = 'https://raw.githubusercontent.com';
const LIMIT = { files: 20000, bytes: 150e6 };
const oops = (kind, message, more) => Object.assign(new Error(message), { told: true, kind, ...more });
const pause = (ms) => new Promise((ok) => setTimeout(ok, ms));
const enc = (path) => path.split('/').map(encodeURIComponent).join('/');

// A few at a time. The first thing that goes wrong stops the rest.
async function many(list, width, run) {
  let at = 0, bad = null;
  await Promise.all(Array.from({ length: Math.min(width, list.length) }, async () => { while (at < list.length && !bad) { const i = at++; try { await run(list[i], i); } catch (e) { bad = bad || e; } } }));
  if (bad) throw bad;
}

class Hub {
  // `token` is the visitor's own, from connecting GitHub. Without it, GitHub answers 60 questions an hour.
  constructor(token) { this.token = token || ''; this.left = Infinity; this.reset = 0; this.next = 0; this.store = 3000; }
  get headers() { return this.token ? { Authorization: 'Bearer ' + this.token } : {}; }
  async ask(path, { accept = 'application/vnd.github+json', body, tries = 0, quiet } = {}) {
    // GitHub asks for at most 900 questions a minute.
    if (this.token) { const now = Date.now(), at = Math.max(now, this.next); this.next = at + 70; if (at > now) await pause(at - now); }
    let r;
    try { r = await fetch(API + path, { method: body ? 'POST' : 'GET', headers: { Accept: accept, ...this.headers, ...(body ? { 'Content-Type': 'application/json' } : {}) }, body: body && JSON.stringify(body), credentials: 'omit', referrerPolicy: 'no-referrer' }); } catch {
      if (tries < 3) { await pause(800 * 2 ** tries); return this.ask(path, { accept, body, tries: tries + 1, quiet }); }
      throw oops('offline', 'GitHub can’t be reached. Check your internet and try again.');
    }
    const left = r.headers.get('x-ratelimit-remaining');
    if (left !== null && !body) { this.left = +left; this.reset = +r.headers.get('x-ratelimit-reset') * 1000; }
    if (r.ok) return r;
    const wait = +r.headers.get('retry-after');
    if (r.status === 401 && this.token) throw oops('signin', 'Your connection to GitHub has ended. Connect it again to go on.');
    if ((r.status === 403 || r.status === 429) && left === '0') throw oops('limit', `${this.token ? 'GitHub’s limit for this hour is used up.' : 'GitHub only answers a few questions an hour from visitors who aren’t connected, and they are used up.'} Try again at ${new Date(this.reset).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}.`, { reset: this.reset });
    // A 403 is either "slower, please" or a closed door. Only the first is worth waiting for.
    if (r.status === 403 && !wait && !/rate limit|abuse/i.test(await r.text().catch(() => ''))) throw oops('denied', 'GitHub doesn’t let Helper Bot open this project. If it belongs to an organisation, someone there may have to allow it first.', { status: 403 });
    if ((r.status === 403 || r.status === 429 || r.status >= 500) && tries < 4) { await pause(wait ? Math.min(wait, 90) * 1000 : 1500 * 2 ** tries); return this.ask(path, { accept, body, tries: tries + 1, quiet }); }
    throw oops(r.status === 404 || r.status === 422 ? 'missing' : 'github', 'GitHub didn’t answer the way we expected. Try again in a minute.', { status: r.status });
  }
  async json(path, o) { return (await this.ask(path, o)).json(); }
  // Every page of a list, until `enough` says so.
  async pages(path, enough, tell) { const all = []; for (let page = 1; ; page++) { const v = await this.json(`${path}${path.includes('?') ? '&' : '?'}per_page=100&page=${page}`); all.push(...v); if (tell) tell(all.length); if (v.length < 100 || enough(all)) return all; } }
}

// Which project, which version of it, and the list of its files.
async function project(hub, q) {
  const home = `/repos/${q.owner}/${q.repo}`;
  let about;
  try { about = await hub.json(home); } catch (e) {
    if (e.kind === 'missing') throw oops('missing', `There is no public project called ${q.owner}/${q.repo}. Check the link.` + (hub.token ? ' If it is a private one, give Helper Bot access to it first.' : ' If it is private, connect your GitHub first.'));
    throw e;
  }
  // A link can point deeper into a branch: try the whole path as its name, then shorter ones.
  let ref = q.ref || about.default_branch, sha = '';
  for (let name = ref; !sha; name = name.slice(0, name.lastIndexOf('/'))) {
    try { sha = await (await hub.ask(`${home}/commits/${enc(name)}`, { accept: 'application/vnd.github.sha' })).text(); ref = name; } catch (e) {
      if (e.status === 409 || (e.kind === 'missing' && !q.ref)) throw oops('empty', 'This project has no files yet.');
      if (e.kind !== 'missing') throw e;
      if (!name.includes('/')) throw oops('missing', `This project has no branch called ${q.ref}.`);
    }
  }
  const tree = await hub.json(`${home}/git/trees/${sha}?recursive=1`);
  const files = tree.tree.filter((f) => f.type === 'blob' && f.mode !== '120000'), size = files.reduce((n, f) => n + f.size, 0);
  const big = (what) => oops('big', `This project ${what}, which is more than a browser should handle. The app can check it on your computer.`);
  if (tree.truncated || files.length > LIMIT.files) throw big(`has more than ${LIMIT.files.toLocaleString()} files`);
  if (size > LIMIT.bytes) throw big(`is ${Math.round(size / 1e6)} MB`);
  if (!files.length) throw oops('empty', 'This project has no files yet.');
  return { owner: about.owner.login, repo: about.name, full: about.full_name, main: about.default_branch, ref, sha, secret: about.private, mine: !!(about.permissions && about.permissions.push), home, files, size };
}

const blob = async (hub, p, sha) => new Uint8Array(await (await hub.ask(`${p.home}/git/blobs/${sha}`, { accept: 'application/vnd.github.raw+json' })).arrayBuffer());
// One file as it was at some commit, or null if it can't be had. `id` is its content's own name at GitHub, if known.
async function raw(hub, p, sha, path, id, tries = 0) {
  if (p.secret) { try { return new Uint8Array(await (await hub.ask(`${p.home}/contents/${enc(path)}?ref=${sha}`, { accept: 'application/vnd.github.raw+json' })).arrayBuffer()); } catch (e) { if (e.kind === 'missing') return null; throw e; } }
  let r = null;
  try { r = await fetch(`${RAW}/${p.owner}/${p.repo}/${sha}/${enc(path)}`, { credentials: 'omit', referrerPolicy: 'no-referrer' }); if (r.ok) return new Uint8Array(await r.arrayBuffer()); } catch { /* tried again below */ }
  if (r && (r.status === 404 || r.status === 451)) return null;
  // Ad blockers stop files with names like `ads.js`. Asked for by what is in it, the file has no such name.
  if (!r && tries > 0 && id) return blob(hub, p, id);
  if (tries > 5) throw oops('offline', 'GitHub stopped sending files. Wait a few minutes and try again.');
  await pause(r && +r.headers.get('retry-after') ? Math.min(60, +r.headers.get('retry-after')) * 1000 : 600 * 2 ** tries);
  return raw(hub, p, sha, path, id, tries + 1);
}

// All files, into memory. The same content in two places is fetched and kept once.
async function files(hub, p, disk, tell) {
  const by = new Map();
  for (const f of p.files) { if (!by.has(f.sha)) by.set(f.sha, []); by.get(f.sha).push(f); }
  let got = 0, said = 0;
  const keep = (sha, data) => {
    for (const f of by.get(sha)) { disk.put(`/w/src/${p.repo}/${f.path}`, data); got++; }
    if (Date.now() - said > 250 || got === p.files.length) { said = Date.now(); tell('files', { got, of: p.files.length }); }
  };
  const list = [...by.values()].map((f) => f[0]).sort((a, b) => b.size - a.size);
  const one = async (f) => {
    const data = p.secret ? await blob(hub, p, f.sha) : await raw(hub, p, p.sha, f.path, f.sha);
    // A repaired copy with a file missing would be worse than none.
    if (!data || (data.length !== f.size && !p.secret)) return keep(f.sha, await blob(hub, p, f.sha));
    keep(f.sha, data);
  };
  if (!p.secret) return many(list, 16, one);
  // Private files come in groups: a hundred small ones in one answer.
  const groups = [], alone = list.filter((f) => f.size > 200e3);
  let g = null, n = 0;
  for (const f of list.filter((x) => x.size <= 200e3)) { if (!g || g.length >= 100 || n + f.size > 2e6) { groups.push((g = [])); n = 0; } g.push(f); n += f.size; }
  await many(groups, 4, async (list) => {
    const v = await hub.json('/graphql', { body: { query: `query($o:String!,$n:String!){repository(owner:$o,name:$n){${list.map((f, i) => `f${i}:object(oid:"${f.sha}"){...on Blob{text isBinary isTruncated}}`).join(' ')}}}`, variables: { o: p.owner, n: p.repo } } });
    const repo = (v.data && v.data.repository) || {};
    await many(list, 6, async (f, i) => {
      const b = repo[`f${i}`], data = b && !b.isBinary && !b.isTruncated && typeof b.text === 'string' ? bytes.encode(b.text) : null;
      // Anything that isn't exactly the file, such as text in an old encoding, is fetched by itself.
      if (data && data.length === f.size) keep(f.sha, data); else await one(f);
    });
  });
  await many(alone, 6, one);
}

// Older versions, on every branch: where a key that was deleted can still be read.
const DIFF = 'application/vnd.github.diff';
async function history(hub, p, feed, old, tell) {
  const home = p.home, line = (c) => ({ sha: c.sha, date: ((c.commit.committer || c.commit.author || {}).date || '').slice(0, 10), message: c.commit.message, merge: c.parents.length > 1 });
  const spare = hub.token ? 300 : 12, room = () => (hub.enough ? 0 : Math.max(0, hub.left - spare));
  let complete = true, list = [];
  const where = {}, seen = new Set();
  const take = (cs, branch) => { const fresh = cs.filter((c) => !seen.has(c.sha)).map(line); tell('list', { got: list.length + fresh.length }); fresh.forEach((c) => { seen.add(c.sha); if (branch) where[c.sha] = branch; }); list.push(...fresh); };
  try { take(await hub.pages(`${home}/commits?sha=${p.sha}`, (all) => hub.enough || all.length >= (hub.token ? 20000 : 300), (n) => tell('list', { got: n })), ''); } catch (e) { if (e.kind !== 'limit') throw e; complete = false; }
  let branches = 1;
  if (room() > 0) try {
    const all = (await hub.pages(`${home}/branches`, (b) => b.length >= 300)).filter((b) => b.name !== p.ref);
    branches += all.length;
    for (const b of all) {
      if (seen.has(b.commit.sha)) continue;
      if (!room()) { complete = false; break; }
      take(await hub.pages(`${home}/commits?sha=${b.commit.sha}`, (cs) => seen.has(cs[cs.length - 1].sha) || cs.length >= 3000), b.name);
    }
  } catch (e) { if (e.kind !== 'limit') throw e; complete = false; }
  // The newest first as far as GitHub lets us, but read from old to new.
  const total = list.length, cache = p.secret || !globalThis.caches ? null : await caches.open('helperbot-commits').catch(() => null), key = (c) => `${API}${home}/commits/${c.sha}?diff`;
  const known = new Set(cache ? (await cache.keys()).map((r) => r.url) : []);
  let can = room();
  const work = list.filter((c) => c.merge || known.has(key(c)) || can-- > 0);
  if (work.length < total) complete = false;
  work.reverse();
  let did = 0;
  const closed = [], texts = new Array(work.length);
  let at = 0, batch = [], size = 0, names = {};
  const send = () => { if (!batch.length) return; const b = new Uint8Array(size); let k = 0; for (const x of batch) { b.set(x, k); k += x.length; } closed.push(...feed(b, names)); batch = []; size = 0; names = {}; };
  const flush = (end) => {
    for (; at < work.length && texts[at] !== undefined; at++) { const t = texts[at]; texts[at] = null; if (!t) continue; if (where[work[at].sha]) names[work[at].sha] = where[work[at].sha]; batch.push(t); size += t.length; if (size > 2e6) send(); }
    if (end) send();
  };
  await many(work, 12, async (c, i) => {
    // Don't run far ahead of the reading: what was fetched and not yet read takes up memory.
    while (i - at > 200) await pause(30);
    let diff = '';
    if (hub.enough) { complete = false; texts[i] = ''; return flush(); }
    if (!c.merge) try { diff = await changes(hub, home, c, cache && known.has(key(c)) ? await cache.match(key(c)) : null, cache && key(c), cache); } catch (e) {
      if (e.kind === 'limit') { complete = false; texts[i] = ''; return; }
      if (e.kind !== 'missing' && e.kind !== 'github') throw e;
      complete = false;
    }
    texts[i] = bytes.encode(`\x01${c.sha} ${c.date}\n${c.message}\x02\n${diff}\n`);
    flush();
    if (++did % 10 === 0 || did === work.length) tell('commits', { got: did, of: work.length });
  });
  flush(true);
  // What was read of other projects long ago makes room.
  if (cache) { const all = await cache.keys(); for (const r of all.slice(0, Math.max(0, all.length - 5000))) await cache.delete(r); }
  // Zips, spreadsheets and databases that were deleted later. The ones that are still there were read with the other files.
  const today = new Set(p.files.map((f) => f.path));
  for (const [sha, date, file] of closed.filter((c) => !today.has(c[2])).slice(0, 200)) { let b = null; try { b = await raw(hub, p, sha, file); } catch { complete = false; } old({ sha, date, file }, b && b.length < 40e6 ? b : null); }
  return { branches, complete, total, ...(total ? {} : { why: 'GitHub doesn’t answer more questions from visitors this hour, so the older versions were not read.' }) };
}
// What one commit changed. GitHub gives big ones only file by file.
async function changes(hub, home, c, had, key, cache) {
  if (had) return (had.headers.get('x-packed') ? new Response(had.body.pipeThrough(new DecompressionStream('gzip'))) : had).text();
  let diff;
  try { diff = await (await hub.ask(`${home}/commits/${c.sha}`, { accept: DIFF })).text(); } catch (e) {
    if (e.status !== 406 && e.status !== 422 && !(e.status >= 500)) throw e;
    diff = '';
    for (let page = 1; page <= 10; page++) {
      const v = await hub.json(`${home}/commits/${c.sha}?per_page=100&page=${page}`);
      for (const f of v.files || []) diff += `diff --git a/${f.filename} b/${f.filename}\n${f.patch ? `--- a/${f.filename}\n+++ b/${f.filename}\n${f.patch}\n` : `Binary files a/${f.filename} and b/${f.filename} differ\n`}`;
      if ((v.files || []).length < 100) break;
    }
  }
  // Packed, they take about a fifth of the space.
  if (cache && diff.length < 300e3 && --hub.store >= 0) cache.put(key, globalThis.CompressionStream ? new Response(new Response(diff).body.pipeThrough(new CompressionStream('gzip')), { headers: { 'x-packed': 'gzip' } }) : new Response(diff)).catch(() => {});
  return diff;
}

/* ---- as a worker ---- */
async function serve(post, next, mod, on = {}) {
  const q = await next(), hub = on.hub = new Hub(q.token), disk = new Disk(), tell = (what, v) => post({ [what === 'stage' ? 'stage' : 'live']: what === 'stage' ? v : [what, v] }), count = (what, v) => post({ count: [what, v] });
  const p = await project(hub, q);
  // Gets ready while the files arrive.
  const engine = mod();
  post({ project: { repo: p.full, branch: p.ref, sha: p.sha, mine: p.mine, secret: p.secret } });
  await files(hub, p, disk, count);
  const e = await new Engine(await engine, disk, p.repo, tell, q.env || {}).start();
  const r = await look(e, { name: p.repo, display: p.full, url: `https://github.com/${p.full}.git`, branch: p.ref, sha: p.sha }, (feed, old) => history(hub, p, feed, old, count), (page, clone) => post({ page, live: ['clone', clone], stage: 'leaks' }));
  post({ detection: r.detection });
  const choice = await next();
  const done = await repairSafely(e, r.kept, choice.profile, choice.host);
  const modes = Object.fromEntries(p.files.filter((f) => done.changes[f.path] !== undefined && f.mode === '100755').map((f) => [f.path, f.mode]));
  const zip = (b) => (b ? new Blob([b], { type: 'application/zip' }) : null);
  post({ done: { result: done.result, name: done.name, zip: zip(done.zip), applied: zip(done.applied), changes: done.changes, modes, memory: e.memory } });
}
if (typeof WorkerGlobalScope !== 'undefined' && globalThis instanceof WorkerGlobalScope) {
  const waiting = [], got = [], on = {};
  // `enough`: the visitor doesn't want to wait for the rest of the history.
  onmessage = ({ data }) => { if (data.enough) { if (on.hub) on.hub.enough = true; return; } const w = waiting.shift(); if (w) w(data); else got.push(data); };
  const next = () => (got.length ? Promise.resolve(got.shift()) : new Promise((ok) => waiting.push(ok)));
  const mod = () => WebAssembly.compileStreaming(fetch('/static/engine.wasm' + location.search));
  serve(postMessage, next, mod, on).catch((e) => postMessage({ error: { text: e.told ? e.message : 'Something went wrong while working on this project. Nothing of yours was changed.', kind: e.kind || 'broke', detail: e.told ? '' : String(e).slice(0, 200) } }));
}

if (typeof module === 'object') module.exports = { Disk, Engine, look, repair, repairSafely, Hub, project, files, history, serve };
