// Builds the website in demo/dist. Needs wasm-pack.
//
// The facts come from demo/data, docs and a run of the library, so a page cannot say more than they do.
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { cpSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { lineOf, source } from './data/check.mjs';
import { rows } from './data/matrix.mjs';
import { groups } from './data/spec.mjs';
import { card } from './site/card.mjs';
import { pages } from './site/pages.mjs';

const at = (path) => fileURLToPath(new URL(path, import.meta.url));
const git = (...args) => execFileSync('git', args, { cwd: at('.'), encoding: 'utf8' }).trim();
const write = (path, text) => {
  mkdirSync(dirname(at(path)), { recursive: true });
  writeFileSync(at(path), text);
};

// Compile first: an Intel wasm-pack on an Arm Mac cannot start the linker for build scripts.
execFileSync('cargo', ['build', '--lib', '--release', '--target', 'wasm32-unknown-unknown'], { cwd: at('.'), stdio: 'inherit' });
execFileSync('wasm-pack', ['build', at('.'), '--release', '--target', 'web', '--out-dir', at('pkg'), '--out-name', 'demo', '--no-pack', '--no-typescript'], { stdio: 'inherit' });
const wasm = readFileSync(at('pkg/demo_bg.wasm'));
const library = await import('./pkg/demo.js');
library.initSync({ module: wasm });

if (git('rev-parse', '--is-shallow-repository') === 'true') throw new Error('the page names the commit of each test: fetch the full history');
const commits = new Map();
const commitOf = (path, test) => {
  const key = `${path} ${test}`;
  if (!commits.has(key)) commits.set(key, git('log', '--reverse', '--format=%h', '--abbrev=7', `-Sfn ${test}(`, '--', `:/${path}`).split('\n')[0]);
  if (!commits.get(key)) throw new Error(`no commit adds ${key}: commit it first`);
  return commits.get(key);
};
const run = (seed, loss, late) => {
  const [kept, lost] = [true, false].map((saved) => JSON.parse(library.replay(seed, loss, late, saved)));
  return { kept, lost };
};

const clauses = groups.flatMap((g) => g.clauses);
const count = (s) => clauses.filter((c) => c.status === s).length;
const targets = readdirSync(at('../fuzz/fuzz_targets')).filter((f) => f.endsWith('.rs')).length;
const build = {
  sha: process.env.SITE_SHA || git('rev-parse', 'HEAD'),
  branch: process.env.SITE_BRANCH ?? git('branch', '--show-current'),
  url: process.env.SITE_URL || 'https://coap-verified.pages.dev',
  seeds: git('log', '-1', '--format=%h', '--abbrev=7', '--', '../fuzz/seeds'),
  wasm: Math.round(wasm.length / 1024),
  summary: `${clauses.length} RFC clauses, ${rows.length} faults, ${targets} fuzz targets`,
};
const site = {
  build,
  trace: JSON.parse(readFileSync(at('data/trace-7.json'), 'utf8')),
  seeds: Array.from({ length: 12 }, (_, i) => run(i + 1, 15, 10)),
  lines: JSON.parse(readFileSync(at('data/lines.json'), 'utf8')),
  inspect: (hex) => JSON.parse(library.inspect(Buffer.from(hex, 'hex'))),
  doc: (name) => source(`docs/${name}`),
  line: (path, test) => lineOf(source(path), test),
  commitOf,
};
const digest = createHash('sha256').update(JSON.stringify([rows, groups])).digest('hex').slice(0, 12);

rmSync(at('dist'), { recursive: true, force: true });
for (const [path, text] of Object.entries(pages(site))) write(`dist/${path}`, text);
write('dist/app.js', readFileSync(at('site/app.mjs'), 'utf8').replace('/*LIBRARY*/', "import init, { inspect, replay } from './demo.js';"));
cpSync(at('site/render.mjs'), at('dist/render.js'));
for (const f of ['style.css', 'icon.svg', '_headers']) cpSync(at(`site/${f}`), at(`dist/${f}`));
for (const f of ['demo.js', 'demo_bg.wasm']) cpSync(at(`pkg/${f}`), at(`dist/${f}`));
write('pkg/card.html', card({ ...build, digest, targets, faults: rows.length, counts: ['checked', 'fuzzed', 'tested', 'part', 'deferred'].map(count) }));
console.log(`demo/dist: ${build.summary}, WebAssembly ${build.wasm} KB, data ${digest}, commit ${build.sha.slice(0, 7)}`);
