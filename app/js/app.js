import { createSession } from './engine.js';
import lesson from '../lessons/recon-basics.js';

const $ = (id) => document.getElementById(id);
const STORE = `zeph.progress.${lesson.id}`;
const screen = $('screen');
const input = $('cmd');
const history = [];
let histPos = 0;

function load() {
  try { return Math.min(Number(localStorage.getItem(STORE)) || 0, lesson.steps.length); } catch { return 0; }
}
function save(n) { try { localStorage.setItem(STORE, String(n)); } catch { /* storage may be blocked */ } }

let session = createSession(lesson, load());

function print(text, cls = 'out') {
  const p = document.createElement('p');
  p.className = `ln ${cls}`;
  p.textContent = text;
  screen.appendChild(p);
  screen.scrollTop = screen.scrollHeight;
}

function renderProgress() {
  const ol = $('steps');
  ol.replaceChildren(...lesson.steps.map((s, i) => {
    const li = document.createElement('li');
    li.textContent = s.title;
    li.className = i < session.index ? 'done' : i === session.index ? 'now' : '';
    return li;
  }));
  $('objective').textContent = session.step ? session.step.objective : 'Lesson complete.';
}

function renderBlue(blue) {
  $('blue').hidden = false;
  $('blue-summary').textContent = blue.summary;
  $('blue-detect').textContent = blue.detection;
  $('blue-fix').textContent = blue.remediation;
  $('blue-logs').replaceChildren(...blue.logs.flatMap((l) => {
    const h = document.createElement('div');
    h.className = 'log-src';
    h.textContent = l.source;
    const pre = document.createElement('pre');
    pre.textContent = l.lines.join('\n');
    return [h, pre];
  }));
}

function intro() {
  screen.replaceChildren();
  print(lesson.intro, 'sys');
  print('Type "help" for built-ins or "hint" if you are stuck.', 'sys');
  if (session.step) print(`Step ${session.index + 1}/${session.total}: ${session.step.objective}`, 'warn');
}

function handle(line) {
  print(lesson.prompt + line, 'cmd');
  const r = session.run(line);
  if (r.type === 'empty') return;
  if (r.action === 'clear') { screen.replaceChildren(); return; }
  if (r.action === 'reset') { save(0); $('blue').hidden = true; intro(); renderProgress(); return; }
  r.output.forEach((o) => print(o, r.type === 'ok' || r.type === 'builtin' ? 'out' : 'bad'));
  if (r.type === 'ok') {
    print(`✓ ${r.explain}`, 'ok why');
    if (r.blue) renderBlue(r.blue);
    save(session.index);
    if (r.done) lesson.debrief.forEach((d) => print(d, 'sys'));
    else print(`Next, step ${session.index + 1}/${session.total}: ${session.step.objective}`, 'warn');
  } else if (r.type === 'wrong' || r.type === 'scope' || r.type === 'unknown') {
    print(`✗ ${r.explain}`, 'bad why');
  }
  renderProgress();
}

$('prompt-label').textContent = lesson.prompt;
$('lesson-title').textContent = `L${lesson.level} red team · ${lesson.title}`;
$('prompt-form').addEventListener('submit', (e) => {
  e.preventDefault();
  const v = input.value;
  input.value = '';
  if (v.trim()) { history.push(v); histPos = history.length; }
  handle(v);
});
input.addEventListener('keydown', (e) => {
  if (e.key === 'ArrowUp' && histPos > 0) { input.value = history[--histPos]; e.preventDefault(); }
  if (e.key === 'ArrowDown' && histPos < history.length) { input.value = history[++histPos] ?? ''; e.preventDefault(); }
});
$('btn-hint').addEventListener('click', () => { handle('hint'); input.focus(); });
$('btn-reset').addEventListener('click', () => { handle('reset'); input.focus(); });
screen.addEventListener('click', () => { if (!getSelection().toString()) input.focus(); });

intro();
renderProgress();
input.focus();

if ('serviceWorker' in navigator) {
  navigator.serviceWorker.register('sw.js').catch(() => { /* offline support is optional */ });
}
