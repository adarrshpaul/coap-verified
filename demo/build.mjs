// Builds demo/dist/index.html: one file with the library inside. Needs wasm-pack.
import { execFileSync } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const at = (path) => fileURLToPath(new URL(path, import.meta.url));
// Compile first: an Intel wasm-pack on an Arm Mac cannot start the linker for build scripts.
execFileSync('cargo', ['build', '--lib', '--release', '--target', 'wasm32-unknown-unknown'], { cwd: at('.'), stdio: 'inherit' });
execFileSync('wasm-pack', ['build', at('.'), '--release', '--target', 'web', '--out-dir', at('pkg'), '--out-name', 'demo', '--no-pack', '--no-typescript'], { stdio: 'inherit' });
const wasm = readFileSync(at('pkg/demo_bg.wasm'));
const glue = readFileSync(at('pkg/demo.js'), 'utf8').replace(/^export (?=class|function)/gm, '').replace(/^export \{[^}]*\};?$/gm, '');
const library = `${glue}
initSync({ module: Uint8Array.from(atob('${wasm.toString('base64')}'), (c) => c.charCodeAt(0)) });`;
if (/^export /m.test(glue) || library.includes('</script')) throw new Error('the wasm-bindgen output has a new shape');
const html = readFileSync(at('page.html'), 'utf8').replace('/*LIBRARY*/', () => library);
mkdirSync(at('dist'), { recursive: true });
writeFileSync(at('dist/index.html'), html);
console.log(`demo/dist/index.html: ${Math.round(html.length / 1024)} KB, of which WebAssembly ${Math.round(wasm.length / 1024)} KB`);
