// The before-and-after graphs. Used by the site and by the page that `helperbot harden --test` saves, so it
// depends on nothing else. Every number is counted or measured; what is worked out says so on the page.
'use strict';
// eslint-disable-next-line no-unused-vars
function drawCompare(root, data, opts = {}) {
  const el = (tag, cls, ...kids) => { const e = document.createElement(tag); if (cls) e.className = cls; e.append(...kids.filter((k) => k !== null && k !== undefined)); return e; };
  const calm = opts.calm || matchMedia('(prefers-reduced-motion: reduce)').matches;
  const count = (n, one, more) => `${n} ${n === 1 ? one : more || one + 's'}`;
  const size = (b) => (b < 1024 ? `${b} bytes` : b < 1048576 ? `${(b / 1024).toFixed(b < 10240 ? 1 : 0)} KB` : `${(b / 1048576).toFixed(1)} MB`);
  const time = (s) => (s < 0.05 ? 'under 0.1 s' : `${s.toFixed(s < 10 ? 1 : 0)} s`);
  const less = (a, b) => Math.round((1 - b / a) * 100);

  /* ---- one row: a name and two bars from the same start ---- */
  const tip = el('div', 'ba-tip');
  tip.hidden = true;
  tip.setAttribute('role', 'presentation');
  const showTip = (row, text) => { tip.textContent = text; tip.hidden = false; const a = row.getBoundingClientRect(), b = root.getBoundingClientRect(); tip.style.transform = `translate(${Math.max(0, Math.min(a.left - b.left, b.width - tip.offsetWidth))}px, ${a.top - b.top - tip.offsetHeight - 6}px)`; };
  function row(name, before, after, most, say, more) {
    const bar = (cls, v, start) => {
      const fill = el('i'), val = el('span', 'ba-val', say(v)), track = el('div', `ba-track ${cls}`, el('div', 'ba-lane', fill), val);
      const share = most ? v / most : 0;
      fill.style.transform = `translateX(${(start - 1) * 100}%)`;
      val.style.left = `calc(${share.toFixed(4)} * (100% - var(--ba-room)) + 8px)`;
      return { track, go() { fill.style.transform = `translateX(${(share - 1) * 100}%)`; track.classList.add('there'); }, zero: v === 0 };
    };
    // "After" starts where "before" ends and shrinks to where it is now, so the change is what you see.
    const a = bar('ba-before', before, 0), b = bar('ba-after', after, most ? before / most : 0);
    const r = el('div', 'ba-row', el('div', 'ba-name', name), a.track, b.track);
    r.tabIndex = 0;
    r.setAttribute('role', 'img');
    const text = more || `${name}: ${say(before)} before, ${say(after)} after`;
    r.setAttribute('aria-label', text);
    r.addEventListener('pointerenter', (e) => { if (e.pointerType !== 'touch') showTip(r, text); });
    r.addEventListener('pointerleave', () => { tip.hidden = true; });
    r.addEventListener('focus', () => showTip(r, text));
    r.addEventListener('blur', () => { tip.hidden = true; });
    r.run = (wait) => {
      if (calm) { a.go(); b.go(); return; }
      setTimeout(a.go, wait);
      setTimeout(b.go, wait + 520);
    };
    return r;
  }
  const legend = () => el('p', 'ba-key', el('span', 'ba-before', 'Before'), el('span', 'ba-after', 'After the repairs'));
  const table = (head, rows) => {
    const t = el('table'), top = el('tr');
    head.forEach((h) => { const c = el('th', null, h); c.scope = 'col'; top.append(c); });
    t.append(el('thead', null, top), el('tbody', null, ...rows.map((r) => el('tr', null, ...r.map((x, i) => { const c = el(i ? 'td' : 'th', null, String(x)); if (!i) c.scope = 'row'; return c; })))));
    return el('details', 'ba-numbers', el('summary', null, 'See the numbers'), el('div', 'ba-scroll', t));
  };
  const rows = [];
  const plot = (list) => { rows.push(...list); return el('div', 'ba-plot', ...list); };

  /* ---- how safe ---- */
  const s = data.safety, [was, left] = s.problems, gone = was - left;
  const safe = el('section', 'ba-panel ba-safe', el('h3', null, 'How safe'));
  if (!was) safe.append(el('p', 'ba-say', 'No open problems were found, so there was nothing to repair.'));
  else {
    safe.append(el('p', 'ba-say', gone ? `${gone} of ${count(was, 'problem')} ${gone === 1 ? 'is' : 'are'} gone in the repaired copy. The score goes from ${s.before} to ${s.after}.` : `None of the ${count(was, 'problem')} could be repaired safely by itself. They are on your list, with what to do.`));
    if (gone) safe.append(el('p', 'ba-cap', 'Open problems, by what an attacker could do with them'), legend());
    const most = Math.max(...s.kinds.map((k) => k.before));
    if (gone) safe.append(plot(s.kinds.map((k) => row(k.name, k.before, k.after, most, String, `${k.name}: ${count(k.before, 'open problem')} before, ${k.after || 'none'} after`))));
    safe.append(table(['What an attacker could do', 'Before', 'After'], [...s.kinds.map((k) => [k.name, k.before, k.after]), ['Score out of 100', s.before, s.after]]));
    if (left && gone) safe.append(el('p', 'ba-note', `The ${left === 1 ? 'one' : left} left ${left === 1 ? 'needs' : 'need'} a decision from you, so ${left === 1 ? 'it is' : 'they are'} on your list.`));
  }

  /* ---- how fast ---- */
  const w = data.weight, t = data.trial, fast = el('section', 'ba-panel', el('h3', null, 'How fast'));
  const wait = (b) => b / data.phone;
  const pages = ((t && t.pages) || []).filter((p) => p.status[0] === 200 && !p.locked && p.bytes[0] > 1500);
  if (pages.length) {
    const a = pages.reduce((n, p) => n + p.bytes[0], 0), b = pages.reduce((n, p) => n + p.bytes[1], 0), top = [...pages].sort((x, y) => y.bytes[0] - x.bytes[0]).slice(0, 7), biggest = Math.max(...top.flatMap((p) => p.bytes));
    fast.append(el('p', 'ba-say', b < a * 0.97 ? `Your pages are ${less(a, b)}% smaller to download: ${size(a)} before, ${size(b)} after.` : 'Your pages are as big as before, and nothing got slower to download.'), el('p', 'ba-cap', 'What a visitor downloads'), legend(),
      plot(top.map((p) => row(p.path === '/' ? 'Front page' : p.path, p.bytes[0], p.bytes[1], biggest, size, `${p.path}: ${size(p.bytes[0])} in ${p.ms[0]} ms before, ${size(p.bytes[1])} in ${p.ms[1]} ms after`))),
      table(['Address', 'Size before', 'Size after', 'Server time before', 'Server time after'], pages.map((p) => [p.path, size(p.bytes[0]), size(p.bytes[1]), `${p.ms[0]} ms`, `${p.ms[1]} ms`])),
      el('p', 'ba-note', `Measured on this computer: your app ran twice, once as it was and once repaired. For ${top[0].path === '/' ? 'the front page' : top[0].path} the server itself needed ${top[0].ms[0]} ms before and ${top[0].ms[1]} ms after.`));
  } else if (w && w.after < w.before) {
    // Something that arrives at once either way isn't worth a graph.
    const slow = wait(w.before) >= 0.1;
    fast.append(el('p', 'ba-say', `Your front page is ${less(w.before, w.after)}% smaller to download${slow ? ', so it arrives sooner.' : '. It is small, so it arrived almost at once before as well.'}`), legend(),
      plot([row('Size of the download', w.before, w.after, w.before, size)]), slow ? plot([row('Time to arrive on a slow phone', wait(w.before), wait(w.after), wait(w.before), time)]) : '',
      table(['Front page', 'Before', 'After'], [['Size', size(w.before), size(w.after)], ['Time on a slow phone', time(wait(w.before)), time(wait(w.after))]]),
      el('p', 'ba-note', `Worked out from your files: ${w.page}${w.files > 1 ? ` and ${count(w.files - 1, 'script or style', 'scripts and styles')} it loads` : ''}. Pictures and files from other sites aren’t counted. A slow phone gets 1.6 megabits a second.`));
  } else if (w && w.by) {
    fast.append(el('p', 'ba-say', `No change here: ${w.by} already compresses what it sends.`), el('p', 'ba-big', size(w.after), el('small', null, `for your front page, about ${time(wait(w.after))} on a slow phone`)), el('p', 'ba-note', 'The protections don’t slow your page down. Worked out from your files; pictures aren’t counted.'));
  } else if (w) {
    fast.append(el('p', 'ba-say', 'No change: nothing in the repaired copy makes your page faster or slower to download.'), el('p', 'ba-big', size(w.after), el('small', null, `for your front page, about ${time(wait(w.after))} on a slow phone`)));
  } else fast.append(el('p', 'ba-say', 'There is no page here that is big enough to compare. Speed has not changed.'));

  /* ---- does it still work ---- */
  const nothing = t && !t.rounds, ran = t && (t.suites.length || t.pages.length), odd = t && t.notes.some((n) => n.startsWith('Still different')), c = data.check || { checks: [], undone: [] }, work = el('section', 'ba-panel ba-work', el('h3', null, 'Does everything still work?'));
  const ticks = [];
  ((t && t.suites) || []).forEach((x) => ticks.push(`Your own tests (${x.name}): ${x.before.passed} passed before, ${x.after.passed} after${x.before.failed ? `. ${x.before.failed} failed before as well` : ''}`));
  if (t && t.pages && t.pages.length) ticks.push(`Your app started, and ${count(t.pages.length, 'address answers', 'addresses answer')} the same as before`);
  if (t && t.headers && t.headers[1] > t.headers[0]) ticks.push(`It now sends ${t.headers[1]} of the 6 headers that protect visitors. It sent ${t.headers[0]} before`);
  c.checks.forEach((x) => ticks.push(x.what));
  if (!ticks.length && !c.undone.length) work.append(el('p', 'ba-say', 'Nothing in your own code had to change, so there was nothing that could break.'));
  else {
    work.append(el('p', 'ba-say', ticks.length ? `${odd ? 'Not everything. ' : ran ? 'Yes. ' : ''}After the repairs we ${ran ? 'tested' : 'checked'} the copy${c.undone.length ? `, took back what would have broken something, and ${ran ? 'tested' : 'checked'} it again from the start` : ''}. ${odd ? 'Something is still different; it is listed below. Look at it before you use the copy.' : ran ? 'Everything that worked before still does.' : 'Nothing we checked stopped working.'}` : 'Your code was left exactly as it was, because every repair we tried would have broken something.'));
    work.append(el('ul', 'ba-ticks', ...ticks.map((x) => el('li', null, x))));
    if (c.undone.length) work.append(el('h4', null, 'Taken back'), el('ul', 'ba-back', ...c.undone.slice(0, 12).map((u) => el('li', null, el('b', null, u.what.replace(/`/g, '')), ` in ${u.file}${u.line ? ` line ${u.line}` : ''}: ${u.why.replace(/`/g, '')}.`))));
    if (!t) {
      const note = el('p', 'ba-note', opts.own ? 'So far this only reads the repaired code. To see your app really run, before and after, use the test below.' : 'This reads the repaired code but doesn’t run it: we never run your code on our server. The app does, on your own computer. ');
      if (!opts.own) { const a = el('a', null, 'Get the app'); a.href = opts.site ? '#app' : 'https://helperbot-xe08.onrender.com/#app'; note.append(a); }
      work.append(note);
    }
  }
  if (t && !ran && !nothing) work.append(el('p', 'ba-note', 'Your project couldn’t be run on this computer, so only its code was checked:'));
  if (t && t.notes.length && !nothing) work.append(el('ul', 'ba-notes', ...t.notes.map((n) => el('li', null, n.replace(/`/g, '')))));

  root.replaceChildren(el('div', 'ba-grid', safe, fast, work), tip);
  const go = () => rows.forEach((r, i) => r.run(Math.min(i, 10) * 90));
  if (calm || !('IntersectionObserver' in window)) return go();
  const seen = new IntersectionObserver((x) => { if (x.some((e) => e.isIntersecting)) { seen.disconnect(); go(); } }, { threshold: 0.2 });
  seen.observe(safe);
}
