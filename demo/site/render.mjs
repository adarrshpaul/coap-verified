// HTML for bytes, runs and checks. The build uses it for the first view, and the browser for each change.

export const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c]);
// A long test name breaks after an underscore, not inside a word.
export const name = (text) => esc(text).replaceAll('_', '_<wbr>');
export const number = (n) => n.toString().replace(/\B(?=(\d{3})+$)/g, ',');
const pairs = (hex) => hex.match(/../g) ?? [];
const door = (s) => (s.open ? 'open' : 'locked');

/** The bytes, and below them what each group means. Byte and row have the same data-field. */
export function frame(hex, report) {
  const bytes = pairs(hex);
  const fields = report.fields.map((f, i) => ({ ...f, i, bytes: bytes.slice(f.start, f.end) }));
  const seen = new Set();
  const spans = fields.filter((f) => f.end > f.start && !seen.has(f.start) && seen.add(f.start));
  const wire = spans.map((f) => `<span class="group" data-field="${f.i}">${f.bytes.map((b) => `<span>${b}</span>`).join('')}</span>`).join('');
  const rows = fields.map((f) => `<tr data-field="${f.i}"><td class="at">${f.end - f.start > 1 ? `${f.start}–${f.end - 1}` : f.start}</td><th scope="row">${esc(f.name)}</th><td>${esc(f.text)}</td></tr>`).join('');
  return `<div class="wire" role="img" aria-label="${bytes.length} bytes: ${bytes.join(' ')}">${wire}</div>
<div class="scroll" tabindex="0" role="group" aria-label="Decoded fields"><table class="fields"><thead><tr><th scope="col">Byte</th><th scope="col">Field</th><th scope="col">Value</th></tr></thead><tbody>${rows}</tbody></table></div>`;
}

const LEVEL = { error: 'Invalid', option: 'Refused option', note: 'Note' };

export function problems(report) {
  if (!report.problems.length) return '<p class="verdict pass">Valid. No rule is broken.</p>';
  const items = report.problems.map((p) => `<li class="${p.level}"><strong>${LEVEL[p.level]}</strong> ${esc(p.text)} <span class="muted">${esc(p.rule)}</span></li>`).join('');
  return `${report.valid ? '' : '<p class="verdict fail">Not valid. The parser refuses this datagram.</p>'}<ul class="problems">${items}</ul>`;
}

/** The first step at which two runs differ. */
export function split(a, b) {
  const same = (x, y) => x && y && ['at', 'who', 'what', 'hex', 'expects', 'ran', 'open'].every((k) => x[k] === y[k]);
  let i = 0;
  while (same(a.steps[i], b.steps[i])) i += 1;
  return i;
}

function delta(run, i) {
  const [x, y] = [run.steps[i - 1], run.steps[i]];
  const change = (p, q) => (p === q ? `${q}` : `${p} → <strong>${q}</strong>`);
  return [change(x.expects, y.expects), change(x.ran, y.ran), change(door(x), door(y))];
}

/** What the checker says about both runs at step `i`. */
export function verdict(kept, lost, i) {
  const [a, b] = [delta(kept, i), delta(lost, i)];
  const row = (name, k) => `<tr><th scope="row">${name}</th><td>${a[k]}</td><td>${b[k]}</td></tr>`;
  return `<table class="check"><thead><tr><th scope="col">Step ${i + 1}, ${number(lost.steps[i].at)} ms</th><th scope="col">A: state restored</th><th scope="col">B: state not saved</th></tr></thead><tbody>
${row('Next expected number', 0)}${row('Commands run', 1)}${row('Door', 2)}
<tr class="result"><th scope="row">Property</th><td class="pass">Holds</td><td class="fail">Broken: number ${lost.number} accepted twice</td></tr></tbody></table>`;
}

const row = (s, i, run) => `<tr data-step="${i}"${s.broken ? ' class="broken"' : ''}><td><button type="button" data-go="${i}" aria-label="Step ${i + 1}${run ? `, run ${run}` : ''}">${i + 1}</button></td><td class="at">${number(s.at)}</td><td>${s.who}</td><td>${esc(s.what)}${s.broken ? ' <strong class="fail">breaks the property</strong>' : ''}</td></tr>`;
const table = (name, steps, from, run) => `<div class="run"><h3>${name}</h3><div class="scroll"><table class="steps"><thead><tr><th scope="col">Step</th><th scope="col">ms</th><th scope="col">Who</th><th scope="col">What</th></tr></thead><tbody>${steps.map((s, k) => row(s, k + from, run)).join('')}</tbody></table></div></div>`;

/** Both runs: first what they share, then side by side. */
export function runs(kept, lost) {
  const at = split(kept, lost);
  return `<details class="shared"><summary>Steps 1 to ${at} are the same in both runs</summary>${table('A and B', kept.steps.slice(0, at), 0)}</details>
<div class="two">${table('A: state restored', kept.steps.slice(at), at, 'A')}${table('B: state not saved', lost.steps.slice(at), at, 'B')}</div>`;
}

export function facts(kept, lost) {
  const list = [
    ['Seed', kept.seed], ['Network', `${kept.loss}% lost, ${kept.late}% late`], ['Rule', kept.rule],
    ['Steps', `A ${kept.steps.length}, B ${lost.steps.length}`], ['Runs differ from', `step ${split(kept, lost) + 1}`],
    ['B breaks at', lost.broken_at === null ? 'no step' : `step ${lost.broken_at + 1}`],
  ];
  return list.map(([k, v]) => `<div><dt>${k}</dt><dd>${esc(v)}</dd></div>`).join('');
}

/** The state of both locks after step `i`. */
export function states(kept, lost, i) {
  const one = (name, run) => {
    const s = run.steps[Math.min(i, run.steps.length - 1)];
    const broken = run.broken_at !== null && i >= run.broken_at;
    return `<tr><th scope="row">${name}</th><td>${s.expects}</td><td>${s.ran}</td><td>${door(s)}</td><td class="${broken ? 'fail' : 'pass'}">${broken ? 'Broken' : 'Holds'}</td></tr>`;
  };
  return `<table class="states"><thead><tr><th scope="col">After step ${i + 1}</th><th scope="col">Next number</th><th scope="col">Commands run</th><th scope="col">Door</th><th scope="col">Property</th></tr></thead><tbody>${one('A', kept)}${one('B', lost)}</tbody></table>`;
}
