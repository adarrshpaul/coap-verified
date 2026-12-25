// The replay controls, the byte inspector and the copy buttons. The pages are complete without this file.
/*LIBRARY*/
import { facts, frame, problems, runs, split, states } from './render.js';

const $ = (selector, from = document) => from.querySelector(selector);
const all = (selector, from = document) => [...from.querySelectorAll(selector)];

for (const b of all('[data-copy]')) {
  if (!navigator.clipboard) break;
  b.hidden = false;
  b.addEventListener('click', async () => {
    const name = b.textContent;
    await navigator.clipboard.writeText(b.dataset.copy).then(() => { b.textContent = 'Copied'; }, () => { b.textContent = 'Select it by hand'; });
    setTimeout(() => { b.textContent = name; }, 1500);
  });
}

// A byte and its row light up together.
document.addEventListener('pointerover', (e) => {
  const field = e.target.closest('[data-field]');
  for (const old of all('.lit')) old.classList.remove('lit');
  if (!field) return;
  const box = field.closest('.pane, #report, #packet');
  for (const f of all(`[data-field="${field.dataset.field}"]`, box ?? document)) f.classList.add('lit');
});

const read = (hex) => JSON.parse(inspect(Uint8Array.from(hex.match(/../g) ?? [], (b) => parseInt(b, 16))));

const box = $('#replay');
const paste = $('.paste');
if (box || paste) {
  await init();

  if (box) {
    const form = $('.settings', box);
    let kept, lost, at;

    const show = (step) => {
      at = Math.max(0, Math.min(step, Math.max(kept.steps.length, lost.steps.length) - 1));
      $('#states').innerHTML = states(kept, lost, at);
      for (const row of all('[data-step]', box)) row.toggleAttribute('data-now', Number(row.dataset.step) === at);
      const common = at < split(kept, lost);
      if (common) $('.shared', box).open = true;
      const [a, b] = [kept, lost].map((r) => r.steps[at]);
      const packets = (common || a?.hex === b?.hex ? [['', a]] : [['Run A: ', a], ['Run B: ', b]]).filter(([, s]) => s?.hex);
      $('#packet').innerHTML = packets.map(([name, s]) => `<h3>${name}bytes of step ${at + 1}</h3>${frame(s.hex, read(s.hex))}`).join('');
      $('[data-move="-1"]', box).disabled = at === 0;
      $('[data-move="1"]', box).disabled = at === Math.max(kept.steps.length, lost.steps.length) - 1;
    };
    const run = () => {
      const [seed, loss, late] = ['seed', 'loss', 'late'].map((n) => Number(form.elements[n].value));
      [kept, lost] = [true, false].map((saved) => JSON.parse(replay(seed, loss, late, saved)));
      $('.facts', box).innerHTML = facts(kept, lost);
      $('#runs').innerHTML = runs(kept, lost);
      show(lost.broken_at ?? split(kept, lost));
    };

    const query = new URLSearchParams(location.search);
    for (const n of ['seed', 'loss', 'late']) {
      const input = form.elements[n];
      const old = input.value;
      if (query.has(n)) input.value = query.get(n);
      if (!input.checkValidity()) input.value = old;
    }
    form.addEventListener('submit', (e) => {
      e.preventDefault();
      run();
      history.replaceState(null, '', `?${new URLSearchParams(new FormData(form))}#replay`);
    });
    box.addEventListener('click', (e) => {
      const { move, jump, go } = e.target.dataset;
      if (move) show(at + Number(move));
      if (go) show(Number(go));
      if (jump) show(jump === 'split' ? split(kept, lost) : lost.broken_at ?? split(kept, lost));
    });
    form.hidden = $('.stepper', box).hidden = false;
    run();
  }

  if (paste) {
    const input = $('#hex');
    const show = () => {
      const hex = input.value.replace(/0x|[\s,:]/gi, '');
      const bad = /[^0-9a-f]/i.test(hex) ? 'Use only the digits 0 to 9 and a to f.' : hex.length % 2 ? 'One digit is missing: each byte has two.' : hex.length > 3000 ? 'This is longer than one datagram. Use 1,500 bytes at most.' : '';
      input.setAttribute('aria-invalid', String(Boolean(bad)));
      if (bad) { $('#report').innerHTML = `<p class="verdict fail">${bad}</p>`; return; }
      const report = read(hex);
      const title = document.createElement('h3');
      title.textContent = report.title;
      $('#report').innerHTML = problems(report) + (hex ? frame(hex, report) : '');
      $('#report').prepend(title);
    };
    input.addEventListener('input', show);
    paste.addEventListener('submit', (e) => e.preventDefault());
    paste.addEventListener('click', (e) => {
      if (!e.target.dataset.hex) return;
      input.value = e.target.dataset.hex.replace(/../g, '$& ').trim();
      show();
    });
    paste.hidden = false;
  }
}
document.documentElement.dataset.ready = '';
