// The engine in the browser against the one on this computer, on a project made by leaky.py and served by
// fake_github.py: the same leaks have to come out, from today's files and from every old version.
//    node own_engine.js PROGRAM
const { spawn, spawnSync, execFileSync } = require('child_process'), fs = require('fs'), os = require('os'), path = require('path'), zlib = require('zlib');
const here = __dirname, program = path.resolve(process.argv[2]), port = 8377, top = fs.mkdtempSync(path.join(os.tmpdir(), 'helperbot-own-'));
const py = process.platform === 'win32' ? 'python' : 'python3';
const check = (ok, what) => { console.log(`${ok ? 'ok  ' : 'FAIL'} ${what}`); if (!ok) process.exitCode = 1; };

// Everything meant for GitHub goes to the stand-in.
const real = globalThis.fetch;
globalThis.fetch = (u, o) => real(String(u).replace('https://api.github.com', `http://127.0.0.1:${port}`).replace('https://raw.githubusercontent.com', `http://127.0.0.1:${port}/raw`), o);
globalThis.XMLHttpRequest = class { open() {} send() { throw new Error('no library files in this test'); } };
const kept = new Map();
globalThis.caches = { open: async () => ({ keys: async () => [...kept.keys()].map((url) => ({ url })), match: async (k) => new Response(kept.get(k)[0], { headers: kept.get(k)[1] }), put: async (k, r) => void kept.set(k, [await r.arrayBuffer(), [...r.headers]]), delete: async (r) => kept.delete(r.url || r) }), delete: async () => kept.clear() };
const { serve } = require('../web/static/engine.js');
const module_ = WebAssembly.compile(zlib.gunzipSync(fs.readFileSync(path.join(here, '../web/vendor/engine.wasm.gz'))));
const state = async (v) => (await real(`http://127.0.0.1:${port}/_state`, v ? { method: 'POST', body: JSON.stringify(v) } : undefined)).json();

// One whole run, the way the page does it.
async function run(ask) {
  const said = { live: {}, counts: [] };
  let give = null;
  const first = [ask], next = () => (first.length ? Promise.resolve(first.shift()) : new Promise((ok) => (give = ok)));
  const post = (m) => { if (process.env.SHOW) console.log(JSON.stringify(m).slice(0, 150)); if (m.live) said.live[m.live[0]] = m.live[1]; else if (m.count) said.counts.push(m.count); else Object.assign(said, m); if (m.detection) setTimeout(() => give({ profile: m.detection.detected, host: m.detection.host })); };
  const t = Date.now();
  await serve(post, next, () => module_);
  said.ms = Date.now() - t;
  return said;
}
const prints = (leaks) => leaks.map((l) => `${l.rule} ${l.fingerprint} ${l.in_files} ${l.severity} ${l.places.map((p) => `${p.file}:${p.line}:${p.commit}:${p.branch || ''}`).sort()}`).sort();

(async () => {
  execFileSync(py, ['-c', `import sys,pathlib; sys.argv=['x']; sys.path.insert(0,${JSON.stringify(here)}); import leaky\nfor n in ('sam/shop','acme/shop'): leaky.build(pathlib.Path(${JSON.stringify(top)})/n)`]);
  fs.writeFileSync(path.join(top, 'private.txt'), 'sam/shop\n');
  const gh = spawn(py, [path.join(here, 'fake_github.py'), String(port), top], { stdio: 'inherit' });
  for (let i = 0; i < 50; i++) { try { await state(); break; } catch { await new Promise((ok) => setTimeout(ok, 100)); } }
  try {
    const native = (r) => JSON.parse(spawnSync(program, ['leaks', path.join(top, r), '--json'], { maxBuffer: 1e8 }).stdout).leaks;
    const open = await run({ owner: 'acme', repo: 'shop' });
    const a = prints(native('acme/shop')), b = prints(open.done.result.leaks), h = open.done.result.history;
    const miss = a.filter((x) => !b.includes(x)), more = b.filter((x) => !a.includes(x));
    check(!miss.length && !more.length, `public project: the same ${a.length} leaks as on this computer`);
    if (miss.length || more.length) console.log('   only here:', miss.slice(0, 6), '\n   only in the browser:', more.slice(0, 6));
    check(h.complete && h.branches === 2 && h.commits === 6, `all of its history was read: ${h.commits} commits on ${h.branches} branches`);
    check(open.done.zip.size > 1000 && Object.keys(open.done.changes).length > 0, `the download is there, and ${Object.keys(open.done.changes).length} files for a pull request`);
    check(open.project.mine === false && open.project.secret === false, 'a stranger’s project can’t be written to');
    const before = (await state()).left;
    const second = await run({ owner: 'acme', repo: 'shop' });
    check(before - (await state()).left <= 7, `a second scan asks GitHub only ${before - (await state()).left} times, the history is remembered`);
    check(second.done.result.history.commits === 6 && JSON.stringify(second.done.result.leaks) === JSON.stringify(open.done.result.leaks), 'and what it remembers reads the same');
    await state({ left: 20 }); kept.clear();
    const few = await run({ owner: 'acme', repo: 'shop' });
    check(!few.done.result.history.complete && few.done.result.history.total === 6, `with few questions left it says what it couldn’t read: ${few.done.result.history.commits} of ${few.done.result.history.total}`);
    for (const [ask, kind] of [[{ owner: 'sam', repo: 'shop' }, 'missing'], [{ owner: 'acme', repo: 'nothing' }, 'missing'], [{ owner: 'acme', repo: 'shop', ref: 'nobranch' }, 'missing'], [{ owner: 'acme', repo: 'shop', token: 'ghu_old' }, 'signin']]) {
      const e = await run(ask).catch((x) => x); check(e.kind === kind, `${ask.owner}/${ask.repo} ${ask.ref || ''}${ask.token ? 'with an old token' : ''}: ${e.message}`);
    }
    await state({ left: 0 });
    const e = await run({ owner: 'acme', repo: 'shop' }).catch((x) => x); check(e.kind === 'limit', `limit used up: ${e.message}`);
    const mine = await run({ owner: 'sam', repo: 'shop', token: 'ghu_test' });
    const c = prints(native('sam/shop')), d = prints(mine.done.result.leaks);
    check(c.length === d.length && c.every((x) => d.includes(x)), `private project with a connected account: the same ${c.length} leaks`);
    check(mine.project.mine && mine.project.secret, 'the owner may send repairs');
    const branch = await run({ owner: 'sam', repo: 'shop', ref: 'try-payments/pay.js', token: 'ghu_test' });
    check(branch.project.branch === 'try-payments', 'a link into another branch opens that branch');
    console.log(`first run ${open.ms} ms, engine ${(open.done.memory / 1e6).toFixed(0)} MB`);
  } finally { gh.kill(); fs.rmSync(top, { recursive: true, force: true }); }
})().catch((e) => { console.error(e); process.exit(1); });
