// Loads dist/azure the way Azure does: the platform supplies @azure/functions-core.
import { cp, mkdir, mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

/** Returns what the package registers: `{ meta, run }`, and the folder to remove. */
export async function loadAzure() {
  const dir = await mkdtemp(join(tmpdir(), 'coap-'));
  await cp('dist/azure', dir, { recursive: true });
  const core = join(dir, 'node_modules/@azure/functions-core');
  await mkdir(core, { recursive: true });
  await writeFile(join(core, 'package.json'), '{"main":"index.js"}');
  await writeFile(
    join(core, 'index.js'),
    `exports.version = '1'; exports.setProgrammingModel = () => {};
     exports.registerHook = () => {}; exports.app = {};
     exports.registerFunction = (meta, run) => { globalThis.registered = { meta, run }; };`,
  );
  await import(join(dir, 'index.mjs'));
  return { ...globalThis.registered, dir };
}
