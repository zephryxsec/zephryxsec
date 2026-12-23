// Pure logic for the SQLi lab: no DOM, so it runs under `node --test` too.
// The query runs on real SQLite (sql.js). Nothing here pattern-matches a
// "correct" payload; feedback is derived from what the database actually did.

export const STEPS = [
  'baseline the login',
  'break the query',
  'become admin',
  'detect yourself',
];

export function createTarget(SQL, adminPassword) {
  const db = new SQL.Database();
  db.run('CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, role TEXT, password TEXT)');
  const add = (row) => db.run('INSERT INTO users (username, role, password) VALUES (?, ?, ?)', row);
  // A normal customer is row 1 on purpose: a bare OR 1=1 lands on them, not on admin.
  add(['ravi', 'customer', `r-${adminPassword}`]);
  add(['admin', 'admin', adminPassword]);
  add(['meera', 'customer', `m-${adminPassword}`]);
  return db;
}

export function buildQuery(user, pass) {
  // The vulnerability: user input concatenated into the SQL text.
  return `SELECT id, username, role FROM users WHERE username = '${user}' AND password = '${pass}'`;
}

export function login(db, user, pass) {
  const sql = buildQuery(user, pass);
  let stmt;
  try {
    stmt = db.prepare(sql); // compiles the first statement only, like most drivers
    if (!stmt.step()) return { sql, status: 401 };
    const [id, username, role] = stmt.get();
    return { sql, status: 200, row: { id, username, role } };
  } catch (e) {
    return { sql, status: 500, error: String(e.message ?? e) };
  } finally {
    stmt?.free();
  }
}

// login --user NAME --pass VALUE. Double quotes group; a single quote is literal.
export function parseCommand(line) {
  const text = line.trim().replace(/[\u2018\u2019]/g, "'").replace(/[\u201C\u201D]/g, '"');
  const name = text.split(/\s+/)[0].toLowerCase();
  if (name !== 'login') return { name };
  const m = text.match(/^login\s+--user\s+(?:"([^"]*)"|(\S+))\s+--pass\s+(?:"([^"]*)"|(\S+))$/i);
  if (!m) return { name, usage: true };
  return { name, user: m[1] ?? m[2], pass: m[3] ?? m[4] };
}

export function diagnose({ user, pass }, result) {
  const input = `${user}\n${pass}`;
  const hasQuote = input.includes("'");
  const logic = /\b(or|and|union|like)\b/i.test(input);
  const comment = /--|\/\*/.test(input);

  if (result.status === 500) {
    const e = result.error;
    if (/unrecognized token: "#/.test(e)) {
      return ['Wrong comment syntax for this database',
        '# starts a comment in MySQL. This target is SQLite, where it is an illegal character. Use -- instead. Fingerprinting the database before choosing a payload saves you this step.'];
    }
    if (/number of result columns/.test(e)) {
      return ['UNION needs matching columns',
        'Your UNION parsed, but both SELECTs must return the same number of columns. Look at the query: how many does the original select?'];
    }
    if (/no such column/.test(e)) {
      return ['The database read your text as a column name',
        'You are outside the string now, so a bare word is treated as an identifier. Text values need their own single quotes.'];
    }
    if (/unrecognized token/.test(e)) {
      return logic || comment
        ? ['A quote is still open',
          "Your quote closed the string early, but the application's own closing quote is still sitting after your payload with no partner. The parser fails before any condition is evaluated. Comment that leftover out with --, or shape your payload so the leftover quote closes a string of yours."]
        : ['You broke the query. That is the finding.',
          'One quote changed the structure of the SQL, so your input is being parsed as code instead of data. The leftover quote is what the parser is complaining about. Next: make the query valid again, on your terms.'];
    }
    if (/syntax error|incomplete input/.test(e)) {
      return ['Outside the string, but not valid SQL',
        'Your quote closed the string, and the parser then choked on what followed. Read the error: it names the token it stopped at. Everything after your quote has to form valid SQL.'];
    }
    return ['The database rejected the query', 'Read the error together with the query above. It tells you which part was not accepted.'];
  }

  if (result.status === 401) {
    if (!hasQuote) {
      return logic || comment
        ? ['Your payload stayed inside the string',
          'Without a single quote you never leave the quoted value. The database compared your whole payload, as plain text, with a stored value.']
        : ['A normal failed login',
          'The query was valid and matched no row. This is your baseline: remember what an ordinary failure looks like, so you can spot a response that differs.'];
    }
    if (comment && !logic) {
      return ['Valid SQL, but the condition is still false',
        'The comment removed everything after it. What is left before it still has to be true for the row you want. Check which conditions survived, and which field you injected into.'];
    }
    return ['Valid SQL, but no row matched',
      'The query parsed, so your quoting is right, but the condition is false for every user. AND binds tighter than OR, so work out how the database groups it. Two quotes in a row are also an escaped quote, which keeps you inside the string.'];
  }

  if (result.row.username !== 'admin') {
    return [`You are in, but as ${result.row.username}`,
      'Your condition is true for more than one row, and the application takes the first one returned. That is an authentication bypass, but not the objective. Make the condition pick out admin.'];
  }
  return ['You are admin',
    comment
      ? 'You ended the string where you wanted and commented out the rest, so the leftover check never ran. No password was needed. On MySQL, -- must be followed by a space.'
      : 'You reshaped the WHERE clause so that it is true for admin without knowing the password.'];
}

// Which steps does a history of attempts complete? Step 4 is the detection rule.
export function progress(attempts) {
  const done = [false, false, false];
  for (const { result } of attempts) {
    if (result.status === 401) done[0] = true;
    if (result.status === 500) done[0] = done[1] = true;
    if (result.status === 200 && result.row.username === 'admin') done[0] = done[2] = true;
  }
  return done;
}

export const YOU = '203.0.113.66';

// Your attempts, mixed with ordinary traffic. Passwords are deliberately absent:
// a sane application never logs them, so a payload in that field is invisible here.
export function buildLog(attempts) {
  const start = attempts.length ? attempts[0].t : 0;
  const at = (s) => start + s * 1000;
  const benign = [
    { t: at(-95), src: '198.51.100.7', user: 'meera', status: 401 },
    { t: at(-80), src: '198.51.100.7', user: 'meera', status: 401 },
    { t: at(-61), src: '198.51.100.7', user: 'meera', status: 401 },
    { t: at(-40), src: '198.51.100.7', user: 'meera', status: 200 },
    { t: at(-33), src: '192.0.2.41', user: "o'brien", status: 500 },
    { t: at(-21), src: '192.0.2.41', user: "o'brien", status: 500 },
    { t: at(-9), src: '192.0.2.88', user: 'ravi', status: 200 },
  ];
  const mine = attempts.map((a) => ({ t: a.t, src: YOU, user: a.user, status: a.result.status }));
  return [...benign, ...mine].sort((a, b) => a.t - b.t);
}

// rule: { status, count, also } -> count events of `status` per source, and
// optionally require at least one `also` event from the same source.
export function runRule(rule, log) {
  const sources = new Map();
  for (const e of log) {
    const s = sources.get(e.src) ?? {};
    s[e.status] = (s[e.status] ?? 0) + 1;
    sources.set(e.src, s);
  }
  const hits = [...sources]
    .filter(([, s]) => (s[rule.status] ?? 0) >= rule.count && (!rule.also || s[rule.also]))
    .map(([src]) => src);
  const falsePositives = hits.filter((src) => src !== YOU);
  const caught = hits.includes(YOU);
  return { hits, caught, falsePositives, pass: caught && !falsePositives.length };
}

const BENIGN = {
  '198.51.100.7': 'meera mistyped her password three times, then got in.',
  '192.0.2.41': "o'brien has an apostrophe in the username, which breaks this query without any attack. That is a real bug report, but not an intrusion: there was never a successful login.",
  '192.0.2.88': 'ravi simply logged in.',
};

export function explainRule(out) {
  if (out.pass) {
    return ['Caught, with no false positives',
      'Errors from the login query followed or accompanied by a success from the same source: that is someone who broke the parser and then got in. Limits: an attacker whose first payload works never triggers the 500, and one who changes IP between requests splits the correlation. Detection buys time. The fix is a parameterised query.'];
  }
  const fp = out.falsePositives.map((s) => `${s}: ${BENIGN[s]}`).join(' ');
  if (!out.caught) {
    return ['Your rule missed the attack', `No hit on ${YOU}, which is you. Look at which status codes your own requests produced, and how many of each.${fp ? ` It also flagged ordinary users. ${fp}` : ''}`];
  }
  return ['Caught, but it also flags ordinary users', `${fp} What did your source do that they did not?`];
}
