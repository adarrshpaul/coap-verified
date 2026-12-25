// Builds the Rust core and writes one loader for each kind of runtime.
import { execFileSync } from 'node:child_process';
import { readFileSync, rmSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const out = fileURLToPath(new URL('../wasm/', import.meta.url));
// `dtls` is larger than all the rest, so it is a file of its own.
for (const [folder, name] of [['wasm', 'coap'], ['wasm-dtls', 'dtls']]) {
  const crate = fileURLToPath(new URL(`../../${folder}/`, import.meta.url));
  execFileSync(
    'wasm-pack',
    ['build', crate, '--release', '--target', 'web', '--out-dir', out, '--out-name', name, '--no-pack'],
    { stdio: 'inherit' },
  );
}
rmSync(`${out}.gitignore`, { force: true });

// Inline bytes: Lambda and Azure bundlers often lose separate .wasm files.
for (const [name, loader] of [['coap', 'init.node.js'], ['dtls', 'dtls.node.js']]) {
  const bytes = readFileSync(`${out}${name}_bg.wasm`).toString('base64');
  writeFileSync(
    `${out}${loader}`,
    `import { initSync } from './${name}.js';
const text = atob('${bytes}');
initSync({ module: Uint8Array.from(text, (c) => c.charCodeAt(0)) });
export * from './${name}.js';
`,
  );
}
// Workers do not compile bytes at run time. They import a compiled module.
writeFileSync(
  `${out}init.workerd.js`,
  `import { initSync } from './coap.js';
import module from './coap_bg.wasm';
initSync({ module });
export * from './coap.js';
`,
);
