// Loaded before anything is drawn, so the page never flashes in the wrong colours.
// Every choice is kept in this browser only.
'use strict';
const Prefs = (() => {
  const KEY = 'helperbot-prefs';
  const DEFAULTS = {
    theme: 'ember', textSize: 'normal', headings: 'serif', motion: 'full', opening: 'always', backdrop: 'rich', glass: 'liquid', grid: true, graphs: true, order: 'steps',
    host: 'detect', confirm: 'ask', hideLow: false, notify: false,
    details: false,
    chat: true, model: 'auto', autoAI: false,
    keep: true, keepChats: true, zips: true, dropCopy: true,
  };
  let v = { ...DEFAULTS };
  try {
    const saved = JSON.parse(localStorage.getItem(KEY) || '{}');
    for (const k in DEFAULTS) if (typeof saved[k] === typeof DEFAULTS[k]) v[k] = saved[k];
  } catch { /* storage is blocked: the defaults apply */ }
  const dark = matchMedia('(prefers-color-scheme: dark)');
  const apply = () => {
    const r = document.documentElement;
    r.dataset.theme = v.theme === 'device' ? (dark.matches ? 'ember' : 'paper') : v.theme === 'paper' ? 'paper' : 'ember';
    r.dataset.text = v.textSize;
    r.dataset.headings = v.headings;
    r.dataset.motion = v.motion;
    r.dataset.grid = v.grid ? 'on' : 'off';
    r.dataset.backdrop = v.backdrop;
    r.dataset.glass = v.glass;
    const m = document.querySelector('meta[name=theme-color]');
    if (m) m.content = r.dataset.theme === 'ember' ? '#0e0a07' : '#ffffff';
  };
  apply();
  dark.addEventListener('change', apply);
  return {
    get: (k) => v[k],
    set(k, x) { v[k] = x; try { localStorage.setItem(KEY, JSON.stringify(v)); } catch { /* kept for this visit */ } apply(); },
    reset() { v = { ...DEFAULTS }; try { localStorage.removeItem(KEY); } catch { /* nothing saved */ } apply(); },
    // Less movement: chosen here, or asked for by the device.
    calm: () => v.motion === 'less' || matchMedia('(prefers-reduced-motion: reduce)').matches,
  };
})();

// Sign-in with Google. Google sends the visitor back with a signed note in the part of the address after
// "#", which browsers never send to a server. We read the name and email from it here and drop the note.
const Account = (() => {
  const KEY = 'helperbot-account', PENDING = 'helperbot-signin';
  let me = null, problem = '', returned = false;
  try { const a = JSON.parse(localStorage.getItem(KEY)); if (a && /^\d{1,40}$/.test(a.id) && typeof a.email === 'string') me = a; } catch { /* signed out */ }

  const text = (part) => new TextDecoder().decode(Uint8Array.from(atob(part.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0)));
  function finish(q) {
    let want = null;
    try { want = JSON.parse(sessionStorage.getItem(PENDING)); sessionStorage.removeItem(PENDING); } catch { /* checked below */ }
    if (q.get('error')) return q.get('error') === 'access_denied' ? 'Sign-in was cancelled.' : 'Google could not sign you in. Try again.';
    // Only accept an answer to a question this very tab asked.
    if (!want || q.get('state') !== want.state) return 'That sign-in link did not start here, so it was ignored. Try again.';
    try {
      const t = JSON.parse(text(q.get('id_token').split('.')[1]));
      const good = t.nonce === want.nonce && t.aud === want.client && ['https://accounts.google.com', 'accounts.google.com'].includes(t.iss) && t.exp * 1000 > Date.now() - 300000 && /^\d{1,40}$/.test(t.sub) && t.email && t.email_verified !== false;
      if (!good) return 'Google’s answer did not check out. Try again.';
      me = { id: t.sub, email: String(t.email).slice(0, 200), name: String(t.name || t.email).slice(0, 100) };
      localStorage.setItem(KEY, JSON.stringify(me));
      return '';
    } catch { return 'Google’s answer could not be read. Try again.'; }
  }
  if (/^#(?:.*&)?(?:id_token|error|state)=/.test(location.hash)) {
    const q = new URLSearchParams(location.hash.slice(1));
    history.replaceState(null, '', location.pathname + '#settings');
    returned = true;
    problem = finish(q);
  }
  const random = () => [...crypto.getRandomValues(new Uint8Array(24))].map((b) => b.toString(16).padStart(2, '0')).join('');
  return {
    get me() { return me; },
    get problem() { return problem; },
    returned,
    // Each account has its own separate storage in this browser.
    space: () => (me ? '-' + me.id : ''),
    signIn(client) {
      const p = { state: random(), nonce: random(), client };
      sessionStorage.setItem(PENDING, JSON.stringify(p));
      location.assign('https://accounts.google.com/o/oauth2/v2/auth?' + new URLSearchParams({
        client_id: client, redirect_uri: location.origin + '/', response_type: 'id_token', scope: 'openid email profile', state: p.state, nonce: p.nonce, prompt: 'select_account',
      }));
    },
    signOut() { localStorage.removeItem(KEY); me = null; },
  };
})();

// Should the opening scene play?
(() => {
  const r = document.documentElement, o = Prefs.get('opening');
  let skip = o === 'never' || Prefs.calm() || Account.returned;
  try {
    if (sessionStorage.getItem('helperbot-replay')) { sessionStorage.removeItem('helperbot-replay'); skip = matchMedia('(prefers-reduced-motion: reduce)').matches; }
    else if (o === 'daily') {
      const today = new Date().toDateString();
      if (localStorage.getItem('helperbot-opened') === today) skip = true;
      localStorage.setItem('helperbot-opened', today);
    }
  } catch { /* storage is blocked: play it */ }
  if (skip) r.classList.add('no-intro');
})();
