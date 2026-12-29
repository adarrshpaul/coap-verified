// The five pages. Everything here is text or comes from `data`, `docs` and a run of the library.
import { esc, facts, frame, name, number, problems, runs, split, states, verdict } from './render.mjs';
import { html, section } from './markdown.mjs';
import { projects, readOn, rows } from '../data/matrix.mjs';
import { groups, readiness } from '../data/spec.mjs';
import { heap, measured, speed } from '../data/benchmarks.mjs';

const REPO = 'https://github.com/adarrshpaul/coap-verified';
const NAV = [['spec/', 'Spec Matrix'], ['traces/', 'Sim Traces'], ['benchmarks/', 'Benchmarks'], ['security/', 'Security']];

export function pages(site) {
  const { build, trace, inspect, doc, line, commitOf } = site;
  const blob = (path, l) => `${REPO}/blob/${build.sha}/${path}${l ? `#L${l}` : ''}`;
  const link = (dir) => (to) => (/^(https?:|#)/.test(to) ? to : new URL(to, `${REPO}/blob/${build.sha}/${dir}/`).href);
  const rfc = (n, id) => `https://www.rfc-editor.org/rfc/rfc${n}#${/^[A-Z]/.test(id) ? 'appendix' : 'section'}-${id}`;
  const own = (path, test) => `<a href="${blob(path, line(path, test))}"><code>${name(test)}</code></a>`;
  const { kept, lost } = trace;
  const at = lost.broken_at;

  const page = (path, title, about, body) => {
    const up = path ? '../' : '';
    const nav = NAV.map(([to, label]) => `<a href="${up}${to}"${to === path ? ' aria-current="page"' : ''}>${label}</a>`).join('');
    return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title}</title>
<meta name="description" content="${esc(about)}">
<meta name="color-scheme" content="light dark">
<meta property="og:title" content="${title}">
<meta property="og:description" content="${esc(about)}">
<meta property="og:type" content="website">
<meta property="og:image" content="${build.url}/card.png">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta property="og:image:alt" content="coap-verified ${build.sha.slice(0, 7)}: ${build.summary}">
<meta name="twitter:card" content="summary_large_image">
<link rel="icon" href="${up}icon.svg" type="image/svg+xml">
<link rel="stylesheet" href="${up}style.css">
<script type="module" src="${up}app.js"></script>
</head>
<body>
<a class="skip" href="#main">Skip to the content</a>
<header><a class="name" href="${up || './'}">coap-verified</a><nav aria-label="Main">${nav}<a href="${REPO}">Repo</a></nav></header>
<main id="main">
${body}
</main>
<footer><p>Built from <a href="${REPO}/commit/${build.sha}"><code>${build.sha.slice(0, 7)}</code></a>${build.branch ? ` (${esc(build.branch)})` : ''}. MIT or Apache-2.0.</p></footer>
</body>
</html>
`;
  };

  const command = (text, label = 'Copy') => `<div class="command"><code>${esc(text)}</code><button type="button" data-copy="${esc(text)}" hidden>${label}</button></div>`;

  // The packet of the attacker, one step before the check.
  const attack = kept.steps[at - 1];
  const hero = `<section class="hero">
<h1>A CoAP library, and the evidence for it</h1>
<p class="lead">For Rust, TypeScript and Python. Here is one encrypted “unlock” that somebody recorded and sent again after the lock lost power, and what the checker says about it.</p>
<div class="two panes">
<figure class="pane"><figcaption><strong>On the wire</strong> ${attack.hex.length / 2} bytes, <a href="${rfc(8613, '6.1')}">OSCORE, RFC 8613</a></figcaption>
${frame(attack.hex, inspect(attack.hex))}</figure>
<figure class="pane"><figcaption><strong>In the checker</strong> seed ${kept.seed}, ${kept.loss}% lost, ${kept.late}% late</figcaption>
<p class="property"><span class="muted">Property</span> ${kept.property}<br><span class="muted">From</span> <a href="${rfc(8613, '7.4')}">RFC 8613, section 7.4</a> and <a href="${rfc(8613, 'B.1')}">appendix B.1</a></p>
<div class="scroll" tabindex="0" role="group" aria-label="Result of both runs">${verdict(kept, lost, at)}</div>
<p>Run B is wrong on purpose: the program does not save the state of the encryption. Our own first example made this mistake. The window that remembers numbers is <a href="${blob('src/proofs.rs', line('src/proofs.rs', 'replay_window'))}">proved with Kani</a> for any number of messages.</p>
<p class="run-it">In a clone of <a href="${REPO}">the repository</a>, this prints the same steps:</p>
${command('cargo run -p coap-demo --example replay -- 7')}</figure>
</div>
</section>`;

  const replay = (title) => `<section id="replay" data-at="${at}">
<h2>${title}</h2>
<p>A phone opens and closes a lock. The lock loses power, and an attacker sends the first message again. Both runs use the same seed, so the network loses the same packets. The only difference is that run B does not save its state.</p>
<form class="settings" hidden><label>Seed <input name="seed" type="number" min="0" max="4294967295" value="${kept.seed}" required></label><label>Lost, % <input name="loss" type="number" min="0" max="60" value="${kept.loss}" required></label><label>Late, % <input name="late" type="number" min="0" max="60" value="${kept.late}" required></label><button>Run</button></form>
<dl class="facts">${facts(kept, lost)}</dl>
<div class="stepper" hidden><button type="button" data-move="-1">Back</button><button type="button" data-move="1">Next step</button><button type="button" data-jump="split">Where they differ</button><button type="button" data-jump="broken">Where B breaks</button></div>
<div class="scroll" id="states" tabindex="0" role="group" aria-label="State of both locks" aria-live="polite">${states(kept, lost, at)}</div>
<div id="packet"></div>
<div id="runs">${runs(kept, lost)}</div>
<p class="muted">Simulated time and network, real library code. The trace is also a file: <a href="${blob('demo/data/trace-7.json')}"><code>trace-7.json</code></a>. CI makes it again and compares.</p>
</section>`;

  const MARK = { proved: ['■', 'Proved'], ci: ['✓', 'CI test'], repo: ['○', 'Test'], none: ['?', 'None found'], out: ['–', 'Out of scope'] };
  const url = (p, c) => (p.id === 'us' ? blob(c.path, line(c.path, c.test)) : `https://github.com/${p.repo}/blob/${p.commit}/${c.path}#L${site.lines[`${p.id}/${c.test}`]}`);
  const cell = (p, c) => {
    const [sign, word] = MARK[c.status];
    const inner = `<span class="sign" aria-hidden="true">${sign}</span> ${word}`;
    return `<td class="mark ${c.status}">${c.path ? `<a href="${url(p, c)}">${inner}</a>` : inner}</td>`;
  };
  const evidence = (r) => projects.map((p) => {
    const c = r.cells[p.id];
    const what = c.path ? `<a href="${url(p, c)}"><code>${name(c.test)}</code></a>` : MARK[c.status][1];
    return `<li><strong>${p.name}</strong> ${what}${c.note ? `. ${esc(c.note)}` : ''}</li>`;
  }).join('');
  const matrix = `<section id="faults">
<h2>What can go wrong, and who tests for it</h2>
<p>Ten ways in which CoAP software fails. Each mark links to one test or proof, at a fixed commit. We read the sources on ${readOn}.</p>
<div class="scroll wide" tabindex="0" role="group" aria-label="Failure matrix"><table class="matrix"><thead><tr><th scope="col">Fault</th>${projects.map((p) => `<th scope="col"><a href="https://github.com/${p.repo}/tree/${p.commit ?? build.sha}">${p.name}</a></th>`).join('')}</tr></thead><tbody>
${rows.map((r) => `<tr><th scope="row"><a href="#fault-${r.id}">${r.title}</a><span class="muted">${r.rule}</span></th>${projects.map((p) => cell(p, r.cells[p.id])).join('')}</tr>`).join('\n')}
</tbody></table></div>
<ul class="legend"><li><strong>■ Proved</strong> A prover checks it in public CI, with the limits in the notes.</li><li><strong>✓ CI test</strong> A test for this fault runs in public CI.</li><li><strong>○ Test</strong> The test exists, but we found no public CI that runs it.</li><li><strong>? None found</strong> We searched the test files and found none. The code can still be right.</li><li><strong>– Out of scope</strong> The project does not have this part.</li></ul>
<p>We chose these faults, and many of them come from faults in our own code, so our column is full for that reason. This table is not a ranking: the others have years of use, and we have none. If we missed a test, <a href="${REPO}/issues/new">tell us</a> and we correct the table.</p>
<h3>Why each one matters, and the test for it</h3>
${rows.map((r) => `<details id="fault-${r.id}"><summary>${r.title}</summary><p>${r.why}</p><ul class="evidence">${evidence(r)}</ul></details>`).join('\n')}
</section>`;

  const examples = [
    ['Encrypted request', attack.hex], ['Plain request', '44011234aabbccddb474656d70'], ['Option 65536', '40011234e0fef3'],
    ['Empty payload', '40011234ff'], ['Unknown critical option', '40011234d1fc07']
  ];
  const start = examples[2][1];
  const inspector = `<section id="inspector">
<h2>Read a packet</h2>
<p>Paste the bytes of one UDP datagram in hex. The parser of this library runs in your browser, and nothing is sent anywhere.</p>
<noscript><p>This part needs JavaScript. Below is one example.</p></noscript>
<form class="paste" hidden><label for="hex">Hex bytes</label><textarea id="hex" rows="2" spellcheck="false" autocomplete="off" autocapitalize="off">${start.replace(/../g, '$& ').trim()}</textarea>
<div class="examples" role="group" aria-label="Examples">${examples.map(([n, h]) => `<button type="button" data-hex="${h}">${n}</button>`).join('')}</div></form>
<div id="report" aria-live="polite"><h3>${inspect(start).title}</h3>${problems(inspect(start))}${frame(start, inspect(start))}</div>
</section>`;

  const limits = `<section>
<h2>What this does not show</h2>
<ul><li>The library is <strong>not formally verified as a whole</strong>. Seven properties are proved, some only for short inputs. <a href="${blob('docs/EVIDENCE.md')}#what-the-proofs-cover">The exact limits</a>.</li>
<li>No independent expert has reviewed the code, and we know of nobody who uses it in production.</li>
<li>Most of the code was written by an AI model, Claude, under the direction of <a href="https://github.com/adarrshpaul">Adarrsh Paul</a>. That is why so many outside programs check it.</li></ul>
</section>`;

  const count = (g, s) => g.clauses.filter((c) => c.status === s).length;
  const STATUS = { checked: ['■', 'Model-checked'], fuzzed: ['✓', 'Fuzzed'], tested: ['✓', 'Tested'], part: ['○', 'In part'], deferred: ['–', 'Not built'] };
  const order = Object.keys(STATUS);
  const clauseRow = (g, c) => {
    const [sign, word] = STATUS[c.status];
    const tests = c.tests.map(([p, t]) => `<li>${own(p, t)} <span class="muted">${commitOf(p, t)}</span></li>`);
    if (c.fuzz) tests.push(`<li><a href="${blob(`fuzz/fuzz_targets/${c.fuzz}.rs`)}"><code>${c.fuzz}</code></a> <span class="muted">fuzzer</span></li>`);
    return `<tr><td><a href="${rfc(g.rfc, c.id)}">${c.id}</a></td><td>${esc(c.rule)}${c.note ? `<span class="muted note">${esc(c.note)}</span>` : ''}</td><td class="mark ${c.status}"><span class="sign" aria-hidden="true">${sign}</span> ${word}</td><td>${tests.length ? `<ul class="tests">${tests.join('')}</ul>` : ''}</td></tr>`;
  };
  const spec = `<h1>RFC clauses, and the test for each</h1>
<p class="lead">${groups.reduce((n, g) => n + g.clauses.length, 0)} clauses that can hurt you if a library gets them wrong. It is a selection, not each sentence of the RFCs. <a href="${blob('docs/RFC-COVERAGE.md')}">All CoAP RFCs</a> and <a href="${blob('docs/RFC7252-RULES.md')}">each MUST of RFC 7252</a> are in the repository.</p>
<p>The hash next to a test is the commit that added it. The fuzzers start from the seeds of <a href="${REPO}/tree/${build.seeds}/fuzz/seeds"><code>${build.seeds}</code></a>.</p>
<ul class="legend"><li><strong>■ Model-checked</strong> Kani tries each possible input, up to the size in the note.</li><li><strong>✓ Fuzzed</strong> A test, and a fuzzer that covers this code.</li><li><strong>✓ Tested</strong> A test covers this rule.</li><li><strong>○ In part</strong> The note says what is missing.</li><li><strong>– Not built</strong></li></ul>
<div class="scroll" tabindex="0" role="group" aria-label="Summary"><table class="summary"><thead><tr><th scope="col">RFC</th>${order.map((s) => `<th scope="col">${STATUS[s][1]}</th>`).join('')}</tr></thead><tbody>${groups.map((g) => `<tr><th scope="row"><a href="#rfc${g.rfc}">${g.rfc} ${g.title}</a></th>${order.map((s) => `<td>${count(g, s) || ''}</td>`).join('')}</tr>`).join('')}</tbody></table></div>
<section id="edge"><h2>What works without a memory</h2>
<p>A function in the cloud forgets everything between two packets. Some parts do not mind. Others need a place that remembers.</p>
<div class="scroll" tabindex="0" role="group" aria-label="Edge and state"><table class="doc edge"><thead><tr><th scope="col">Part</th><th scope="col">Alone in a function</th><th scope="col">Where the state lives</th><th scope="col">Look here</th></tr></thead><tbody>${readiness.map((r) => `<tr><th scope="row">${r.part}</th><td>${r.edge}</td><td>${r.state}</td><td><a href="${blob(r.path)}"><code>${r.path.split('/').pop()}</code></a></td></tr>`).join('')}</tbody></table></div>
<p>In a real cloud account, only AWS and Cloudflare Workers have run, Workers without direct UDP. <a href="${blob('docs/CLOUD.md')}#results">Results for each cloud</a>.</p></section>
${groups.map((g) => `<section id="rfc${g.rfc}"><h2><a href="https://www.rfc-editor.org/rfc/rfc${g.rfc}">RFC ${g.rfc}</a> ${g.title}</h2>
<div class="scroll" tabindex="0" role="group" aria-label="RFC ${g.rfc}"><table class="clauses"><thead><tr><th scope="col">Section</th><th scope="col">Rule</th><th scope="col">Evidence</th><th scope="col">Tests</th></tr></thead><tbody>${g.clauses.map((c) => clauseRow(g, c)).join('')}</tbody></table></div></section>`).join('\n')}`;

  const EV = doc('EVIDENCE.md');
  const faults = ['What the judges found', 'Second round: we looked for faults that need many steps', 'Third round: several servers for one device', 'Fourth round: the missing parts', 'Fifth round: two things at the same time', 'Sixth round: a factory with a bad network'];
  const traces = `<h1>Simulated runs, and the faults we found</h1>
<p class="lead">A seed decides which packets get lost or arrive late. The same seed always gives the same run.</p>
${replay('One incident, step by step')}
<section><h2>The same incident with other seeds</h2>
<p>Run A must hold in each one. Run B shows that the checker can see the fault.</p>
<div class="scroll" tabindex="0" role="group" aria-label="Seeds"><table class="seeds"><thead><tr><th scope="col">Seed</th><th scope="col">Lost, late</th><th scope="col">Steps A, B</th><th scope="col">Run A</th><th scope="col">Run B</th></tr></thead><tbody>${site.seeds.map(({ kept: a, lost: b }) => `<tr><td><a href="?seed=${a.seed}#replay">${a.seed}</a></td><td>${a.lost}, ${a.delayed}</td><td>${a.steps.length}, ${b.steps.length}</td><td class="${a.broken_at === null ? 'pass' : 'fail'}">${a.broken_at === null ? 'Holds' : 'Broken'}</td><td class="fail">Broken at step ${b.broken_at + 1}</td></tr>`).join('')}</tbody></table></div>
<p>This is a small example. <a href="${blob('tests/simulation.rs')}">The long simulation</a> runs 120 days with 20,494 crashes and 94,309 replays.</p></section>
<section id="log"><h2>Faults we found in our own code</h2>
<p>All of them are repaired. The second column says what found each one.</p>
${faults.map((t, i) => `<h3>${['First round: other programs as judges', ...faults.slice(1)][i]}</h3>${html(section(EV, t), link('docs'), 1)}`).join('\n')}</section>
<section id="quirks"><h2>Where programs read the same packet differently</h2>
<p>We gave 25 packets to several parsers. The RFC text leaves one answer for each. A different answer is not a security fault, and often it is a decision to be liberal.</p>
${html(section(doc('LIBRARIES.md'), 'The differences'), link('docs'), 1)}
<p><a href="${blob('docs/LIBRARIES.md')}">How we compared, and what it does not show</a></p></section>
<section id="published"><h2>Published faults that told us where to look</h2>
<p>People who maintain other CoAP software found, repaired and published these. Four of the eight worked against us too.</p>
${html(`### Faults in programs\n${section(doc('KNOWN-FAULTS.md'), 'Faults in programs')}\n\n### Faults that the protocol permits\n${section(doc('KNOWN-FAULTS.md'), 'Faults that the protocol permits')}\n\n### Two reports that are not in the table\n${section(doc('KNOWN-FAULTS.md'), 'Two reports that are not in the table')}`, link('docs'))}</section>`;

  const benchmarks = `<h1>Benchmarks</h1>
<p class="lead">Two measurements of our own code. We do not compare with other libraries, because a fair test needs a server for each one with equal limits, and we have not built that.</p>
<p>Measured on ${measured.date} at <a href="${REPO}/commit/${measured.commit}"><code>${measured.commit}</code></a>, on ${measured.machine}.</p>
<section><h2>Time on the processor</h2>
<p>Three runs of 2 million requests, from 100,000 simulated devices. No sockets: a real server is slower, because the operating system costs time too.</p>
<div class="scroll" tabindex="0" role="group" aria-label="Processor time"><table class="doc num"><thead><tr><th scope="col">Work</th><th scope="col">Time for each</th><th scope="col">On one core</th></tr></thead><tbody>${speed.rows.map(([a, b, c]) => `<tr><th scope="row">${a}</th><td>${b}</td><td>${c}</td></tr>`).join('')}</tbody></table></div>
${command(speed.command)}</section>
<section><h2>Memory under attack</h2>
<p>Eight floods with false addresses and large messages. A server with a limit has the same number after half of the flood and after all of it. The test fails above 25 MiB.</p>
<div class="scroll" tabindex="0" role="group" aria-label="Memory"><table class="doc num"><thead><tr><th scope="col">Flood</th><th scope="col">After half</th><th scope="col">After all</th><th scope="col">When their time is over</th></tr></thead><tbody>${heap.rows.map(([a, ...n]) => `<tr><th scope="row">${a}</th>${n.map((x) => `<td>${x.toFixed(1)} MiB</td>`).join('')}</tr>`).join('')}</tbody></table></div>
<p>Observers stay until the server notifies them and gets no answer, so their memory is not free at the end.</p>
${command(heap.command)}</section>
<section><h2>In your browser</h2><p>The parser, OSCORE and the simulation of this website are ${build.wasm} KB of WebAssembly, before compression.</p></section>
<section><h2>Not measured</h2><ul><li>Throughput over a real network.</li><li>Program size and energy on a microcontroller.</li><li>Cost in any cloud, and time in Azure and Google Cloud. For AWS and Cloudflare Workers there are <a href="${blob('docs/CLOUD.md')}#results">small measurements</a>.</li></ul></section>`;

  const SEC = doc('SECURITY.md');
  const areas = SEC.split('\n').filter((l) => /^## \d+\. /.test(l)).map((l) => l.slice(3));
  const open = [
    ['Full table', 'Many proven clients together can make the server forget old requests in 247 seconds. Then a repeated POST can run again.', '7-full-memory'],
    ['Late commands', 'An attacker can hold back a command and deliver it later. If a late “unlock” is dangerous, put an Echo value or a time in it.', '8-blocked-messages-and-false-certainty'],
    ['Clients without a Request-Tag', 'A server cannot see that somebody held back a block, also with DTLS.', '3-uploads-in-blocks'],
    ['No access check in Rust', 'TypeScript and Python have <code>authorize</code>. In Rust, check in your handler or use access tokens.', '10-who-may-do-what'],
    ['State that is not saved', 'OSCORE is safe after a restart only if your program saves the state before it sends. Run B on the first page shows the result.', '6-encryption'],
  ];
  const security = `<h1>Security</h1>
<p class="lead">No independent expert has reviewed this library. We attacked it ourselves in ten areas. First, what still works against it.</p>
<section><h2>Open</h2><dl class="open">${open.map(([a, b, to]) => `<div><dt><a href="#${to}">${a}</a></dt><dd>${b}</dd></div>`).join('')}</dl></section>
<section><h2>Report a fault</h2>${html(section(SEC, 'Report a fault'), link('docs'))}</section>
${html(['## What the words mean', SEC.slice(SEC.indexOf('| | Meaning |'), SEC.indexOf('## 1. ')), ...areas.map((t) => `## ${t}\n${section(SEC, t)}`), ...['Several servers for one device', 'Known faults in dependencies'].map((t) => `## ${t}\n${section(SEC, t)}`)].join('\n\n'), link('docs'))}`;

  const about = 'A CoAP library for Rust, TypeScript and Python. Each claim links to its test, proof or simulated run.';
  return {
    'index.html': page('', 'coap-verified: a CoAP library, and the evidence for it', about, `${hero}\n${replay('The same incident, step by step')}\n${matrix}\n${inspector}\n${limits}`),
    'spec/index.html': page('spec/', 'Spec Matrix: coap-verified', 'RFC clauses for CoAP, OSCORE, EDHOC and group communication, each with its test and commit.', spec),
    'traces/index.html': page('traces/', 'Sim Traces: coap-verified', 'Repeatable simulated runs, and every fault that we found in our own code.', traces),
    'benchmarks/index.html': page('benchmarks/', 'Benchmarks: coap-verified', 'Processor time and memory under attack, with machine, date and commit.', benchmarks),
    'security/index.html': page('security/', 'Security: coap-verified', 'Ten areas of attack, the test for each, and what still works against this library.', security),
  };
}
