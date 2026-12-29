'use strict';
/* ---- the app on someone's own computer, and how to get it ---- */

// Which computer is this? Phones and tablets can't run the app.
const DEVICE = (() => {
  const p = ((navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform || '') + ' ' + navigator.userAgent;
  if (/android|iphone|ipad|ipod/i.test(p) || (/mac/i.test(p) && navigator.maxTouchPoints > 1)) return 'phone';
  return /win/i.test(p) ? 'windows' : /mac/i.test(p) ? 'macos' : /linux|x11|cros/i.test(p) ? 'linux' : '';
})();
const SYSTEMS = { windows: 'Windows', macos: 'Mac', linux: 'Linux' };
const STEPS = {
  windows: ['Open the download and drag <b>Helper Bot</b> out of it, for example to your desktop.', 'Double-click it. Windows says it protected your PC. Click <b>More info</b>, then <b>Run anyway</b>. It asks this only once.', 'Helper Bot opens in your browser. Choose the folder of your project there.'],
  macos: ['Open the download and drag <b>Helper Bot</b> to your Applications folder.', 'Double-click it. Your Mac says it can’t check the app. Click <b>Done</b>.', 'Open <b>System Settings</b>, then <b>Privacy & Security</b>, scroll down and click <b>Open Anyway</b>. It asks this only once.', 'Helper Bot opens in your browser. Choose the folder of your project there.'],
  linux: ['Unpack the download.', 'Double-click <b>helper-bot</b>, or run it in a terminal with <code>./helper-bot</code>.', 'Helper Bot opens in your browser. Choose the folder of your project there.'],
};

function bold(text) { const f = document.createDocumentFragment(); text.split(/(<b>.*?<\/b>|<code>.*?<\/code>)/).forEach((t) => { const m = t.match(/^<(b|code)>(.*)<\/\1>$/); f.append(m ? el(m[1], null, m[2]) : t); }); return f; }

function drawGetApp(cfg, os = SYSTEMS[DEVICE] ? DEVICE : 'windows') {
  const files = Object.fromEntries(((cfg.download || {}).files || []).map((f) => [f.os, f.url])), get = $('get-app'), page = $('app-steps');
  const kids = [];
  if (DEVICE === 'phone') kids.push(el('p', null, 'The app is for computers. Open this page on your Windows, Mac or Linux computer to get it.'));
  else { const a = el('a', 'download', `Download for ${SYSTEMS[os]}`); a.href = files[os] || cfg.download.page; kids.push(a, el('p', 'hint', 'Free and open source. No account.')); }
  const others = el('p', 'hint', DEVICE === 'phone' ? 'It runs on ' : 'Also for ');
  Object.keys(SYSTEMS).filter((x) => DEVICE === 'phone' || x !== os).forEach((x, i) => { if (i) others.append(DEVICE === 'phone' && i === 1 ? ', ' : ' and '); others.append(DEVICE === 'phone' ? SYSTEMS[x] : button(SYSTEMS[x], 'linkish', () => drawGetApp(cfg, x))); });
  get.replaceChildren(...kids, others);
  const ol = el('ol');
  STEPS[os].forEach((t) => { const li = el('li'); li.append(bold(t)); ol.append(li); });
  const sums = el('a', null, 'release page');
  sums.href = cfg.download.page; sums.target = '_blank'; sums.rel = 'noopener noreferrer';
  const why = el('p');
  why.append('Windows and macOS warn about every app whose maker hasn’t bought a signing certificate from them, and we haven’t. The app is built in public by GitHub from the source code, and the ', sums, ' lists its fingerprints so you can check your download.');
  page.replaceChildren(el('h2', null, `Opening it for the first time on ${SYSTEMS[os]}`), ol, ...(os === 'linux' ? [] : [el('h2', null, 'Why the warning?'), why]),
    el('h2', null, 'What it needs'), el('p', null, 'Nothing to look at your project. To run the real test, it needs what your project itself needs: Node.js for JavaScript projects, Python for Python projects.'));
}

/* ---- being the app ---- */
async function chooseFolder() {
  const b = $('pick-folder');
  b.disabled = true;
  b.textContent = 'Choose it in the window that opened';
  try {
    const { path } = await api('/api/app/folder', {});
    if (path) startScan(path);
  } catch (e) {
    runSec.classList.remove('hidden');
    $('show').classList.add('hidden');
    $('run-repo').textContent = '';
    showError(e.message);
    urlInput.focus();
  }
  b.disabled = false;
  b.textContent = 'Choose the folder of my project';
}

function hasClosed() {
  if (!$('closed').classList.contains('hidden')) return;
  $('closed').classList.remove('hidden');
  $('closed-h').focus();
  document.title = 'Helper Bot has closed';
}

function beTheApp() {
  APP.on = true;
  document.documentElement.classList.add('own');
  $('lede').textContent = 'Choose the folder of your project, or paste a GitHub link. Helper Bot finds the security holes, repairs what it safely can in a copy, tests that everything still works, and shows you before and after.';
  urlInput.placeholder = 'Or a GitHub link, or a path';
  urlInput.setAttribute('aria-label', 'GitHub link, or the path of a folder on this computer');
  $('hint').textContent = 'Everything happens on this computer. Your project isn’t uploaded anywhere.';
  $('how-keep').textContent = 'You are using the app, so it never leaves this computer.';
  // Here the folder comes first, and the link is the other way in.
  form.before($('folder-go'));
  $('folder-go').classList.remove('hidden');
  $('pick-folder').onclick = chooseFolder;
  $('quit').classList.remove('hidden');
  $('quit').onclick = async () => { await api('/api/app/quit', {}).catch(() => {}); hasClosed(); };
  let silent = 0;
  const alive = async () => { try { await api('/api/app/alive', {}); silent = 0; } catch { if (++silent > 2) hasClosed(); } };
  alive();
  setInterval(() => { if ($('closed').classList.contains('hidden')) alive(); }, 20000);
  // The app ends a little after its last page is closed.
  addEventListener('pagehide', () => navigator.sendBeacon('/api/app/bye'));
  addEventListener('pageshow', (e) => { if (e.persisted) alive(); });
}

// Repairs that were put into folders, with a way back.
async function putRows() {
  const { puts } = await api('/api/app/puts');
  if (!puts.length) return [['Repairs in your folders', 'Nothing has been put into a folder yet.', null]];
  return puts.map((p) => [p.folder, `${plural(p.changed, 'file')} changed and ${p.added} added, ${ago(p.at)}.`, button('Take them out', 'linkish', async (e) => {
    e.currentTarget.disabled = true;
    try { say('settings-note', taken(await api('/api/app/undo', { id: p.id }))); } catch (x) { say('settings-note', x.message); }
    renderSettings();
  })]);
}
