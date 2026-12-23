// Text always goes in as text nodes, never as HTML: learners type payloads here.
export function h(tag, props = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (v === true) el.setAttribute(k, '');
    else if (v !== false && v != null) el.setAttribute(k, v);
  }
  el.append(...children);
  return el;
}

export const $ = (id) => document.getElementById(id);

// Progress lives only in this browser. Storage can be blocked, so never throw.
export function load(lab) {
  try { return JSON.parse(localStorage.getItem(`labs:v1:${lab}`)) ?? {}; } catch { return {}; }
}
export function save(lab, state) {
  try { localStorage.setItem(`labs:v1:${lab}`, JSON.stringify(state)); } catch { /* not persisted */ }
}
