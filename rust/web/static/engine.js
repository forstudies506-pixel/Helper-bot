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
// `log` holds the history as text; it is kept to start over if the engine has to be restarted.
async function look(e, q, feed) {
  const first = e.step(1, q);
  const page = first.page ? text.decode(e.disk.get('/w/page.html')) : '';
  const history = await feed((chunk, branches) => { e.disk.put('/w/log', chunk); const { closed } = e.step(2, { branches }); e.disk.drop('/w/log'); return closed; }, (f, b) => { if (b) e.disk.put('/w/old', b); e.step(3, { ...f, had: !!b }); e.disk.drop('/w/old'); });
  return { page, detection: e.step(4, { history }) };
}
function repair(e, profile, host) {
  e.step(5, { profile, host });
  const r = e.step(6);
  return { ...r, zip: e.disk.get(r.zip), applied: r.applied ? e.disk.get(r.applied) : null };
}

if (typeof module === 'object') module.exports = { Disk, Engine, look, repair };
