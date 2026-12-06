'use strict';
const $ = (id) => document.getElementById(id);

const form = $('form'), urlInput = $('url'), go = $('go');
const runSec = $('run'), resultSec = $('result');

document.querySelectorAll('.chip').forEach((c) =>
  c.addEventListener('click', () => { urlInput.value = c.dataset.url; urlInput.focus(); }));

form.addEventListener('submit', async (e) => {
  e.preventDefault();
  const url = urlInput.value.trim();
  if (!url) return;
  go.disabled = true;
  resultSec.classList.add('hidden');
  runSec.classList.remove('hidden');
  $('run-error').classList.add('hidden');
  $('run-repo').textContent = 'Starting…';
  $('run-meta').textContent = '';
  $('stages').innerHTML = '';
  try {
    const r = await fetch('/api/jobs', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ url }),
    });
    const data = await r.json();
    if (!r.ok) throw new Error(data.error || 'Could not start.');
    $('run-repo').textContent = data.repo;
    poll(data.id);
  } catch (err) {
    showError(err.message);
    go.disabled = false;
  }
});

function showError(msg) {
  const e = $('run-error');
  e.textContent = msg;
  e.classList.remove('hidden');
}

function renderStages(stages, current, status) {
  const ol = $('stages');
  const names = stages.map((s) => s.id);
  const idx = names.indexOf(current);
  ol.innerHTML = '';
  stages.forEach((s, i) => {
    const li = document.createElement('li');
    li.className = 'stage';
    let mark = '';
    if (status === 'done' || i < idx) { li.classList.add('done'); mark = '✓'; }
    else if (i === idx && status !== 'error') { li.classList.add('active'); }
    const dot = document.createElement('span');
    dot.className = 'dot';
    dot.textContent = mark;
    const label = document.createElement('span');
    label.textContent = s.label;
    li.append(dot, label);
    ol.appendChild(li);
  });
}

async function poll(id) {
  try {
    const r = await fetch('/api/jobs/' + id);
    const j = await r.json();
    renderStages(j.stages || [], j.stage, j.status);
    if (j.status === 'error') { showError(j.error || 'Something went wrong.'); go.disabled = false; return; }
    if (j.status === 'done') { renderResult(j); go.disabled = false; return; }
    setTimeout(() => poll(id), 900);
  } catch (err) {
    showError('Lost contact with the server. ' + err.message);
    go.disabled = false;
  }
}

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text != null) e.textContent = text;
  return e;
}

function renderResult(j) {
  const d = j.result;
  $('run-meta').textContent = `${d.ref} · ${d.commit} · ${(d.zip_bytes / 1024).toFixed(0)} KB`;
  resultSec.classList.remove('hidden');

  $('proof-sub').textContent =
    `${d.files_checked} files checked, ${d.files_changed} changed · ${d.added.length} files added · ${d.total} findings across ${d.entry_points} entry points`;
  const dl = $('download');
  dl.setAttribute('href', j.download);
  dl.setAttribute('download', '');

  const sc = d.scores;
  const scores = $('scores');
  scores.innerHTML = '';
  [['Before', sc.before, ''], ['With added files', sc.now, ''], ['After switch-on', sc.switched_on, ''], ['With code fixes', sc.with_patch, 'to']]
    .forEach(([k, v, cls]) => {
      const box = el('div', 'score ' + cls);
      box.append(el('div', 'v', v), el('span', 'k', k));
      scores.appendChild(box);
    });

  // added files
  $('added-n').textContent = d.added.length;
  const added = $('added');
  added.innerHTML = '';
  d.added.forEach((a) => {
    const li = el('li');
    li.append(el('div', 'p', a.path), el('div', 't', a.title));
    added.appendChild(li);
  });
  const steps = [];
  d.added.forEach((a) => (a.switch_on || []).forEach((s) => steps.push(s)));
  const sw = $('switch');
  if (steps.length) {
    sw.classList.remove('hidden');
    const ol = $('switch-steps');
    ol.innerHTML = '';
    steps.forEach((s) => { const li = el('li'); li.append(frag(s)); ol.appendChild(li); });
  } else { sw.classList.add('hidden'); }

  // code changes
  $('code-n').textContent = d.code.length;
  const code = $('code');
  code.innerHTML = '';
  d.code.forEach((f) => {
    const li = el('li', f.severity);
    const cap = el('div', 'cap');
    cap.append(el('span', 'sev', f.severity), el('span', 'ttl', f.title));
    li.append(cap, el('div', 'where', (f.file || '') + (f.line ? ':' + f.line : '') + (f.cwe ? ' · ' + f.cwe : '')));
    li.append(el('div', 'how', f.fix));
    const sug = f.suggested || f.example;
    if (sug) li.append(el('div', 'sug', sug));
    if (f.rotate) li.append(el('div', 'how', '↻ Rotate this credential — moving it does not un-leak the old value.'));
    code.appendChild(li);
  });

  // outside-the-code actions
  const out = $('outside');
  out.innerHTML = '';
  if (d.outside.length) {
    out.append(el('h4', null, 'Outside the code (' + d.outside.length + ')'));
    const ul = el('ul');
    d.outside.forEach((f) => ul.appendChild(el('li', null, f.title + ' — ' + f.fix)));
    out.appendChild(ul);
  }

  $('report').textContent = d.report_md || '';
  resultSec.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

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
