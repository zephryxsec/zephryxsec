import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import * as E from '../public/assets/js/sqli-engine.js';

const SQL = await createRequire(import.meta.url)('../public/vendor/sql-wasm.js')();
const db = E.createTarget(SQL, 'unguessable');
const run = (user, pass) => {
  const result = E.login(db, user, pass);
  return { user, pass, t: 1e12, result, title: E.diagnose({ user, pass }, result)[0] };
};

for (const [user, pass, status, title, who] of [
  ['admin', 'test', 401, /normal failed login/],
  ['admin', 'OR 1=1--', 401, /stayed inside/],
  ['admin', "'", 500, /That is the finding/],
  ["'", 'x', 500, /./],
  ['admin', "' OR 1=1", 500, /quote is still open/],
  ['admin', "' OR 1=1#", 500, /Wrong comment/],
  ['admin', "' UNION SELECT 1--", 500, /matching columns/],
  ['admin', "' OR foo=1--", 500, /column name/],
  ["o'brien", 'x', 500, /not valid SQL|quote is still open|finding/],
  ['admin', "'--", 401, /still false/],
  ['admin', "' OR 1=2--", 401, /no row matched/],
  ['admin', "''", 401, /Valid SQL/],
  ['admin', "' OR 1=1--", 200, /as ravi/, 'ravi'],
  ['admin', "' OR '1'='1", 200, /as ravi/, 'ravi'],
  ["admin'--", 'x', 200, /You are admin/, 'admin'],
  ["admin'/*", 'x', 200, /You are admin/, 'admin'],
  ["admin' OR '1'='1", 'x', 200, /You are admin/, 'admin'],
  ['admin', "' OR username='admin'--", 200, /You are admin/, 'admin'],
]) {
  test(`${user} / ${pass} -> ${status}`, () => {
    const a = run(user, pass);
    assert.equal(a.result.status, status, JSON.stringify(a));
    assert.match(a.title, title, JSON.stringify(a));
    if (who) assert.equal(a.result.row.username, who);
  });
}

test('stacked statements never run', () => {
  run('admin', "'; DROP TABLE users--");
  assert.equal(run('admin', 'unguessable').result.status, 200);
});

test('command parsing', () => {
  assert.deepEqual(E.parseCommand(`login --user admin --pass "' OR 1=1--"`), { name: 'login', user: 'admin', pass: "' OR 1=1--" });
  assert.deepEqual(E.parseCommand(`login --user admin'-- --pass x`), { name: 'login', user: "admin'--", pass: 'x' });
  assert.equal(E.parseCommand('login --user admin --pass \u201C\u2019\u201D').pass, "'");
  assert.equal(E.parseCommand('login admin').usage, true);
  assert.equal(E.parseCommand('help').name, 'help');
});

test('exactly the intended rules pass, for the shortest solve', () => {
  const log = E.buildLog([run('admin', "'"), run("admin'--", 'x')]);
  const passing = [];
  for (const status of [401, 500, 200]) for (const count of [1, 2, 3, 4, 5]) for (const also of [0, 200, 401, 500]) {
    if (E.runRule({ status, count, also }, log).pass) passing.push([status, count, also].join());
  }
  assert.deepEqual(passing, ['500,1,200', '200,1,500']);
});
