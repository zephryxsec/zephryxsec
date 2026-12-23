import { $, h, load, save } from './util.js';
import * as E from './sqli-engine.js';

const LAB = 'sqli-login-bypass';
const HINTS = [
  ['Send any wrong password first: login --user admin --pass "test"'],
  ['The app wraps your input in single quotes. What happens if your input contains one?', `Send exactly one: login --user admin --pass "'"`],
  ['You can inject into --user as well as --pass. Which field comes first in the WHERE clause?', '-- starts a comment. Everything after it on the line is ignored, including the password check.', `login --user "admin'--" --pass x`],
  ['Look at what your source has that no ordinary user has: a combination, not one status code.', 'Errors come from breaking the parser. The attack only worked if a success came from the same source.'],
];

let saved = load(LAB);
let attempts = [];
let hints = saved.hints ?? [0, 0, 0, 0];
let detected = saved.detected ?? false;
let db;
const history = [];
let cursor = 0;

const out = $('out');
const input = $('cmd');
const print = (text, cls) => { out.append(h('div', cls ? { class: cls } : {}, text)); out.scrollTop = out.scrollHeight; };

const done = () => [...E.progress(attempts), detected];
const current = () => done().indexOf(false);

function persist() {
  save(LAB, {
    attempts: attempts.map(({ user, pass, t }) => ({ user, pass, t })),
    hints, detected, done: done().filter(Boolean).length, of: 4,
  });
}

function feedback(target, title, good, ...body) {
  target.hidden = false;
  target.className = good ? 'feedback good' : 'feedback';
  target.replaceChildren(h('h2', {}, title), ...body);
}

function attempt(user, pass, t) {
  const a = { user, pass, t, result: E.login(db, user, pass) };
  attempts.push(a);
  const { status, error, row } = a.result;
  print(`$ login --user "${user}" --pass "${pass}"`);
  if (status === 200) print(`200 welcome, ${row.username} (role: ${row.role})`, 'green');
  else if (status === 500) print(`500 ${error}`, 'red');
  else print('401 invalid credentials', 'mute');
  return a;
}

function explain(a) {
  const [title, text] = E.diagnose(a, a.result);
  const good = a.result.row?.username === 'admin';
  const sql = h('p', { class: 'sql' }, "SELECT id, username, role FROM users WHERE username = '",
    h('mark', {}, a.user), "' AND password = '", h('mark', {}, a.pass), "'");
  const body = [sql, h('p', {}, text)];
  if (good && !done()[1]) body.push(h('p', {}, 'You skipped step 2. Send a single quote on its own and see how the application gives itself away.'));
  feedback($('feedback'), title, good, ...body);
}

function render() {
  const d = done();
  const now = current();
  $('steps').replaceChildren(...E.STEPS.map((s, i) => h('li',
    { class: d[i] ? 'ok' : i === now ? 'now' : '', 'aria-current': i === now && 'step' },
    `${d[i] ? '[x]' : i === now ? '[>]' : '[ ]'} ${i + 1}. ${s}`)));
  $('status').textContent = now < 0 ? 'complete' : `step ${now + 1} of 4`;
  $('substatus').textContent = `hints used: ${hints.reduce((a, b) => a + b, 0)}`;
  const shown = now < 0 ? [] : HINTS[now].slice(0, hints[now]);
  $('hints').replaceChildren(...shown.map((t) => h('p', {}, t)));
  $('hint').disabled = now < 0 || hints[now] >= HINTS[now].length;
  renderBlue(d[1] && d[2]);
}

function select(id, options) {
  return h('select', { id }, ...options.map(([v, t]) => h('option', { value: v }, t)));
}

function renderBlue(unlocked) {
  const box = $('blue');
  if (!unlocked) {
    box.replaceChildren(h('h2', { class: 'kicker blue' }, '// blue team view'),
      h('p', {}, 'Unlocks after step 3. You will see your own attack in the application log, next to ordinary traffic.'));
    return;
  }
  const log = E.buildLog(attempts);
  const rows = log.map((e) => h('tr', e.src === E.YOU ? { class: 'amber' } : {},
    h('td', {}, new Date(e.t).toISOString().slice(11, 19)), h('td', {}, e.src),
    h('td', {}, String(e.status)), h('td', { class: 'long', title: e.user }, e.user)));
  const result = h('section', { class: 'feedback', 'aria-live': 'polite', hidden: true });
  const show = (o) => {
    const [title, text] = E.explainRule(o);
    feedback(result, title, o.pass, h('p', {}, text));
    if (o.pass) result.append(h('pre', {}, 'row = db.execute(\n  "SELECT id, password_hash FROM users WHERE username = ?",\n  [user]\n)\nargon2.verify(row.password_hash, pass)'));
  };
  const test = () => {
    const rule = { status: +$('r-status').value, count: +$('r-count').value, also: +$('r-also').value };
    const o = E.runRule(rule, log);
    if (o.pass && !detected) { detected = true; persist(); render(); }
    else show(o);
  };
  box.replaceChildren(
    h('h2', { class: 'kicker blue' }, '// blue team view'),
    h('p', {}, 'Your requests are highlighted. Passwords are not logged, so a payload in that field is invisible here. Build a rule that catches you and nobody else.'),
    h('div', { class: 'scroll', tabindex: 0, role: 'region', 'aria-label': 'Application log' },
      h('table', {}, h('thead', {}, h('tr', {}, ...['time', 'source', 'code', 'user'].map((t) => h('th', {}, t)))), h('tbody', {}, ...rows))),
    h('div', { class: 'rule' },
      h('label', {}, 'Same source has status', select('r-status', [[401, '401'], [500, '500'], [200, '200']])),
      h('label', {}, 'at least', select('r-count', [1, 2, 3, 4, 5].map((n) => [n, `${n} time${n > 1 ? 's' : ''}`]))),
      h('label', {}, 'and also has', select('r-also', [[0, 'no condition'], [200, 'a 200'], [401, 'a 401'], [500, 'a 500']])),
      h('button', { class: 'btn small', type: 'button', onclick: test }, 'test rule')),
    result);
  const scroller = box.querySelector('.scroll');
  scroller.scrollTop = scroller.scrollHeight;
  if (detected) show({ pass: true });
}

$('form').addEventListener('submit', (ev) => {
  ev.preventDefault();
  const line = input.value;
  if (!line.trim() || !db) return;
  history.push(line);
  cursor = history.length;
  input.value = '';
  const c = E.parseCommand(line);
  if (c.name === 'login' && !c.usage) {
    const a = attempt(c.user, c.pass, Date.now());
    persist();
    render();
    explain(a);
    return;
  }
  print(`$ ${line}`);
  if (c.name === 'clear') out.replaceChildren();
  else if (c.name === 'hint') $('hint').click();
  else {
    if (c.name !== 'help' && c.name !== 'login') print(`${c.name}: command not found`, 'red');
    print('login --user NAME --pass VALUE   try to log in\nhint                             show a hint\nclear                            clear the screen\n\nWrap values that contain spaces in double quotes. A single quote is sent as is.', 'mute');
  }
});

input.addEventListener('keydown', (ev) => {
  if (ev.key !== 'ArrowUp' && ev.key !== 'ArrowDown') return;
  ev.preventDefault();
  cursor = Math.max(0, Math.min(history.length, cursor + (ev.key === 'ArrowUp' ? -1 : 1)));
  input.value = history[cursor] ?? '';
});

$('hint').addEventListener('click', () => {
  const now = current();
  if (now < 0 || hints[now] >= HINTS[now].length) return;
  hints[now] += 1;
  persist();
  render();
});

$('reset').addEventListener('click', () => {
  attempts = [];
  hints = [0, 0, 0, 0];
  detected = false;
  persist();
  out.replaceChildren();
  $('feedback').hidden = true;
  intro();
  render();
});

function intro() {
  print('[*] target shop.lab.local: SQLite running in this tab, no network traffic', 'mute');
  print('[*] type help for commands', 'mute');
  input.value = 'login --user admin --pass "test"';
}

render();
try {
  const SQL = await window.initSqlJs({ locateFile: (f) => `/vendor/${f}` });
  db = E.createTarget(SQL, crypto.randomUUID());
  intro();
  // Replaying past attempts restores the terminal, the steps and the log.
  for (const a of saved.attempts ?? []) attempt(a.user, a.pass, a.t);
  if (attempts.length) { input.value = ''; explain(attempts.at(-1)); }
  input.disabled = false;
  render();
} catch (e) {
  print(`Could not start the target database: ${e.message}. Reload to try again.`, 'red');
}
