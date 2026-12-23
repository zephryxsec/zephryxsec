import { $, h, load, save } from './util.js';
import { ALERTS, VERDICTS, grade } from './alerts.js';

const LAB = 'alert-triage';
let results = load(LAB).results ?? {}; // id -> { tries, solved }
let index = Math.max(0, ALERTS.findIndex((a) => !results[a.id]?.solved));
let line = null;
let verdict = null;

const solved = () => ALERTS.filter((a) => results[a.id]?.solved);

function renderQueue() {
  $('queue').replaceChildren(...ALERTS.map((a, i) => {
    const r = results[a.id];
    return h('li', {}, h('button', { type: 'button', 'aria-current': i === index && 'true', onclick: () => open(i) },
      `${i + 1}. ${a.title}`,
      h('span', { class: r?.solved ? 'green' : 'mute' }, r?.solved ? 'closed' : 'open')));
  }));
  const n = solved().length;
  const first = solved().filter((a) => results[a.id].tries === 1).length;
  $('status').textContent = n === ALERTS.length ? 'complete' : `${n} of ${ALERTS.length} closed`;
  $('substatus').textContent = n ? `right first time: ${first}` : '';
}

function open(i) {
  index = i;
  line = verdict = null;
  const a = ALERTS[i];
  const box = h('section', { class: 'feedback', 'aria-live': 'polite', hidden: true });
  const submit = h('button', { type: 'button', class: 'btn primary', disabled: true, onclick: () => check(a, box) }, 'submit');
  const pressable = (group, set) => (el, value) => {
    el.addEventListener('click', () => {
      for (const x of group) x.setAttribute('aria-pressed', String(x === el));
      set(value);
      submit.disabled = line === null || verdict === null;
    });
    group.push(el);
    return el;
  };
  const asLine = pressable([], (v) => { line = v; });
  const asVerdict = pressable([], (v) => { verdict = v; });
  $('stage').replaceChildren(
    h('div', { class: 'alert' }, h('h2', {}, a.title), h('p', { class: 'mute' }, a.source)),
    h('p', { class: 'mute' }, '1. Which line decides it?'),
    h('div', { class: 'lines', role: 'group', 'aria-label': 'Evidence' }, ...a.lines.map((l, n) =>
      asLine(h('button', { type: 'button', 'aria-pressed': 'false' }, h('span', {}, l.k), h('span', {}, l.v)), n))),
    h('p', { class: 'mute' }, '2. Your verdict'),
    h('div', { class: 'actions', role: 'group', 'aria-label': 'Verdict' }, ...Object.entries(VERDICTS).map(([id, name]) =>
      asVerdict(h('button', { type: 'button', class: 'btn small', 'aria-pressed': 'false' }, name), id))),
    h('div', { class: 'actions' }, submit),
    box);
  if (results[a.id]?.solved) explain(a, box, a.verdict, a.lines.findIndex((l) => l.key));
  renderQueue();
}

function check(a, box) {
  const g = grade(a, verdict, line);
  const r = results[a.id] ??= { tries: 0, solved: false };
  if (!r.solved) { r.tries += 1; r.solved = g.solved; }
  save(LAB, { results, done: solved().length, of: ALERTS.length });
  explain(a, box, verdict, line);
  renderQueue();
}

function explain(a, box, v, n) {
  const g = grade(a, v, n);
  const title = g.solved ? `Correct: ${VERDICTS[v]}`
    : g.okVerdict ? 'Right verdict, wrong evidence'
    : g.okLine ? 'Right evidence, wrong verdict' : 'Not yet';
  box.hidden = false;
  box.className = g.solved ? 'feedback good' : 'feedback';
  // With the right verdict but the wrong line, do not give the reasoning away.
  box.replaceChildren(h('h2', {}, title), h('p', {}, `${a.lines[n].k}: ${a.lines[n].note}`));
  if (g.solved || !g.okVerdict) box.append(h('p', {}, a.why[v]));
  if (!g.solved) return;
  box.append(h('p', { class: 'mute' }, `ATT&CK: ${a.attack}`));
  const next = ALERTS.findIndex((x) => !results[x.id]?.solved);
  box.append(next < 0
    ? h('p', { class: 'green' }, 'Queue clear. Every alert here is closed.')
    : h('p', {}, h('button', { type: 'button', class: 'btn small', onclick: () => open(next) }, 'next alert')));
}

$('reset').addEventListener('click', () => {
  results = {};
  save(LAB, {});
  open(0);
});

open(index);
