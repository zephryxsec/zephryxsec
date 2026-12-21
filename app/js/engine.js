// Lesson engine: pure logic, no DOM. Runs in the browser and under `node --test`.

/** Split a command line into tokens, honouring single and double quotes. */
export function tokenize(line) {
  const out = [];
  let cur = '';
  let quote = null;
  let has = false;
  for (const ch of line.trim()) {
    if (quote) {
      if (ch === quote) quote = null;
      else cur += ch;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
      has = true;
    } else if (/\s/.test(ch)) {
      if (cur || has) out.push(cur);
      cur = '';
      has = false;
    } else {
      cur += ch;
      has = true;
    }
  }
  if (cur || has) out.push(cur);
  return out;
}

const IPV4 = /(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d.])/g;

/** Return every IPv4 address mentioned in the tokens. */
export function ipsIn(tokens) {
  const found = [];
  for (const t of tokens) for (const m of t.matchAll(IPV4)) found.push(m[0]);
  return found;
}

export function inScope(ip, scopePrefix) {
  return ip.startsWith(scopePrefix);
}

/**
 * A session walks one lesson. `run(line)` returns:
 *  { type, output: string[], explain?: string, blue?: object, advanced: boolean, done: boolean }
 * type: 'ok' | 'wrong' | 'scope' | 'builtin' | 'unknown' | 'empty'
 */
export function createSession(lesson, startStep = 0) {
  let index = Math.min(Math.max(startStep, 0), lesson.steps.length);

  const current = () => lesson.steps[index] ?? null;

  function builtin(cmd) {
    const step = current();
    switch (cmd) {
      case 'help':
        return ['Built-ins: help, hint, objective, tools, clear, reset', 'Everything else is a simulated command. Type what you would type on a real engagement.'];
      case 'tools':
        return ['Simulated tools: ' + lesson.tools.join(', ')];
      case 'objective':
        return step ? [`Step ${index + 1}/${lesson.steps.length}: ${step.title}`, step.objective] : ['Lesson complete.'];
      case 'hint':
        return step ? [step.hint] : ['Lesson complete. Type reset to run it again.'];
      default:
        return null;
    }
  }

  function run(line) {
    const trimmed = line.trim();
    const base = { output: [], advanced: false, done: index >= lesson.steps.length };
    if (!trimmed) return { ...base, type: 'empty' };

    const tokens = tokenize(trimmed);
    const cmd = tokens[0];

    if (cmd === 'clear' || cmd === 'reset') {
      if (cmd === 'reset') index = 0;
      return { ...base, type: 'builtin', action: cmd, done: false };
    }
    const b = builtin(cmd);
    if (b) return { ...base, type: 'builtin', output: b };

    if (index >= lesson.steps.length) {
      return { ...base, type: 'builtin', output: ['Lesson complete. Type reset to run it again.'] };
    }

    // Scope guard runs before anything else: out-of-scope targets never execute.
    const bad = ipsIn(tokens).filter((ip) => !inScope(ip, lesson.scopePrefix));
    if (bad.length) {
      return {
        ...base,
        type: 'scope',
        output: [`${cmd}: refused by rules of engagement (${bad[0]} is not in ${lesson.scope})`],
        explain: lesson.scopeExplain,
      };
    }

    if (!lesson.tools.includes(cmd)) {
      return {
        ...base,
        type: 'unknown',
        output: [`bash: ${cmd}: command not found`],
        explain: `Not part of this lab's toolkit. Available: ${lesson.tools.join(', ')}. Type "hint" if you are stuck.`,
      };
    }

    const step = current();
    const verdict = step.check(tokens);
    if (!verdict.ok) {
      return { ...base, type: 'wrong', output: verdict.output ?? [], explain: verdict.why };
    }

    index += 1;
    return {
      ...base,
      type: 'ok',
      output: step.output(tokens),
      explain: step.why,
      blue: step.blue,
      advanced: true,
      done: index >= lesson.steps.length,
    };
  }

  return {
    run,
    get index() { return index; },
    get step() { return current(); },
    get total() { return lesson.steps.length; },
  };
}
