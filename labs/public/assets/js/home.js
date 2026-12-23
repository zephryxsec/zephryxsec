import { load } from './util.js';

for (const el of document.querySelectorAll('[data-lab]')) {
  const { done, of } = load(el.dataset.lab);
  if (!done) continue;
  el.textContent = done === of ? 'complete' : `${done} of ${of}`;
  if (done === of) el.classList.replace('amber', 'green');
}
