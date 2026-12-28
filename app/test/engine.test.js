import test from 'node:test';
import assert from 'node:assert/strict';
import { createSession, tokenize, ipsIn } from '../js/engine.js';
import lesson from '../lessons/recon-basics.js';

const GOOD = [
  'nmap -sn 10.10.10.0/24',
  'nmap -sV -p 22,80,445 10.10.10.5',
  'curl -I http://10.10.10.5',
  'gobuster dir -u http://10.10.10.5 -w /usr/share/wordlists/dirb/common.txt',
  'curl http://10.10.10.5/backup/',
];

test('tokenize handles quotes', () => {
  assert.deepEqual(tokenize(`curl -A "my agent" 'x y'`), ['curl', '-A', 'my agent', 'x y']);
});

test('ipsIn finds addresses inside URLs and ranges', () => {
  assert.deepEqual(ipsIn(['http://10.10.10.5/backup/', '1.2.3.4']), ['10.10.10.5', '1.2.3.4']);
});

test('happy path completes the lesson and returns blue team data each step', () => {
  const s = createSession(lesson);
  GOOD.forEach((cmd, i) => {
    const r = s.run(cmd);
    assert.equal(r.type, 'ok', `${cmd}: ${r.explain}`);
    assert.ok(r.blue.logs.length && r.blue.detection && r.blue.remediation, `step ${i} blue data`);
  });
  assert.equal(s.run('nmap -sn 10.10.10.0/24').type, 'builtin');
  assert.equal(s.index, 5);
});

test('wrong commands are rejected with an explanation and do not advance', () => {
  const cases = [
    ['ping -c 1 10.10.10.5', 0],
    ['nmap -sS 10.10.10.0/24', 0],
    ['nmap -sn 10.10.10.5', 0],
    ['nmap -A 10.10.10.5', 1, GOOD[0]],
    ['nmap -p 22,80 10.10.10.5', 1, GOOD[0]],
    ['curl http://10.10.10.5', 2, GOOD[0], GOOD[1]],
    ['gobuster -u http://10.10.10.5 -w /usr/share/wordlists/dirb/common.txt', 3, GOOD[0], GOOD[1], GOOD[2]],
    ['gobuster dir -u http://10.10.10.5 -w /tmp/nope.txt', 3, GOOD[0], GOOD[1], GOOD[2]],
    ['ffuf -u http://10.10.10.5 -w /usr/share/wordlists/dirb/common.txt', 3, GOOD[0], GOOD[1], GOOD[2]],
  ];
  for (const [bad, idx, ...pre] of cases) {
    const s = createSession(lesson);
    pre.forEach((c) => assert.equal(s.run(c).type, 'ok'));
    const r = s.run(bad);
    assert.equal(r.type, 'wrong', bad);
    assert.ok(r.explain.length > 20, bad);
    assert.equal(s.index, idx, bad);
  }
});

test('out-of-scope targets are refused before any tool logic', () => {
  const s = createSession(lesson);
  const r = s.run('nmap -sn 192.168.1.0/24');
  assert.equal(r.type, 'scope');
  assert.equal(s.index, 0);
});

test('unknown commands and built-ins', () => {
  const s = createSession(lesson);
  assert.equal(s.run('hydra -l admin').type, 'unknown');
  assert.equal(s.run('hint').type, 'builtin');
  s.run(GOOD[0]);
  assert.equal(s.run('reset').action, 'reset');
  assert.equal(s.index, 0);
});

test('ffuf alternative is accepted at the brute-force step', () => {
  const s = createSession(lesson, 3);
  assert.equal(s.run('ffuf -u http://10.10.10.5/FUZZ -w /usr/share/wordlists/dirb/common.txt').type, 'ok');
});
