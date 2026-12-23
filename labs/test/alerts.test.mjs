import test from 'node:test';
import assert from 'node:assert/strict';
import { ALERTS, VERDICTS, grade } from '../public/assets/js/alerts.js';

test('every alert is complete and has exactly one solution', () => {
  assert.equal(new Set(ALERTS.map((a) => a.id)).size, ALERTS.length);
  for (const a of ALERTS) {
    let solutions = 0;
    for (const v of Object.keys(VERDICTS)) {
      assert.ok(a.why[v], `${a.id} explains ${v}`);
      a.lines.forEach((l, i) => { assert.ok(l.note, a.id); solutions += grade(a, v, i).solved; });
    }
    assert.equal(solutions, 1, a.id);
  }
});
