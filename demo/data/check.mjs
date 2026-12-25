// Checks that each test on the website exists. Without `--network`, only our own.
// With it, reads each file of the other projects at its commit, and writes the line numbers.
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { projects, rows } from './matrix.mjs';
import { groups } from './spec.mjs';

const root = fileURLToPath(new URL('../../', import.meta.url));
const lines = new URL('lines.json', import.meta.url);

/** The line on which `name` is a whole word: first where it is defined, otherwise anywhere. */
export function lineOf(text, name) {
  const word = name.replace(/[^\w ]/g, '\\$&');
  const all = text.split('\n');
  const defined = all.findIndex((l) => new RegExp(`(^|fn |func |def |void |ZTEST\\(\\w+, )${word}\\b`).test(l));
  return (defined >= 0 ? defined : all.findIndex((l) => new RegExp(`\\b${word}\\b`).test(l))) + 1;
}

export const source = (path) => readFileSync(root + path, 'utf8');

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const problems = [];
  function own(path, test) {
    if (!lineOf(source(path), test)) problems.push(`${path} has no ${test}`);
  }

  for (const row of rows) {
    for (const p of projects) if (!row.cells[p.id]) problems.push(`${row.id} has no cell for ${p.name}`);
    own(row.cells.us.path, row.cells.us.test);
  }
  for (const g of groups) for (const c of g.clauses) for (const [path, test] of c.tests ?? []) own(path, test);

  if (process.argv.includes('--network')) {
    const found = {};
    const files = {};
    for (const row of rows) {
      for (const p of projects.slice(1)) {
        const { path, test } = row.cells[p.id];
        if (!path) continue;
        const url = `https://raw.githubusercontent.com/${p.repo}/${p.commit}/${path}`;
        files[url] ??= await fetch(url).then((r) => (r.ok ? r.text() : ''));
        const line = lineOf(files[url], test);
        if (line) found[`${p.id}/${test}`] = line;
        else problems.push(`${p.name}: ${path} has no ${test}`);
      }
    }
    if (!problems.length) writeFileSync(lines, JSON.stringify(found, null, 1) + '\n');
  }

  const known = JSON.parse(readFileSync(lines, 'utf8'));
  for (const row of rows) for (const p of projects.slice(1)) {
    const { test } = row.cells[p.id];
    if (test && !known[`${p.id}/${test}`]) problems.push(`no line for ${p.name} ${test}: run with --network`);
  }
  if (problems.length) {
    console.error(problems.join('\n'));
    process.exit(1);
  }
  console.log(`${rows.length} faults, ${projects.length} projects, ${groups.length} RFCs: each test exists`);
}
