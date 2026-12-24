// Makes one folder for each cloud in dist/. OpenTofu packs and uploads them.
import { mkdir, rm, writeFile } from 'node:fs/promises';
import { build } from 'esbuild';

await rm('dist', { recursive: true, force: true });
const files = {
  aws: {},
  gcp: {
    'package.json': {
      type: 'module',
      main: 'index.mjs',
      dependencies: { '@google-cloud/functions-framework': '^5.0.0' },
    },
  },
  azure: {
    'package.json': { type: 'module', main: 'index.mjs' },
    'host.json': {
      version: '2.0',
      // The URL is https://<app>.azurewebsites.net/coap
      extensions: { http: { routePrefix: '' } },
    },
  },
};
for (const [cloud, extra] of Object.entries(files)) {
  await build({
    entryPoints: [`${cloud}.mjs`],
    outfile: `dist/${cloud}/index.mjs`,
    bundle: true,
    format: 'esm',
    platform: 'node',
    target: 'node22',
    // The Azure runtime supplies this module.
    external: ['@azure/functions-core'],
    // CommonJS packages in the bundle need `require`.
    banner: {
      js: "import { createRequire } from 'node:module'; const require = createRequire(import.meta.url);",
    },
  });
  await mkdir(`dist/${cloud}`, { recursive: true });
  for (const [name, content] of Object.entries(extra)) {
    await writeFile(`dist/${cloud}/${name}`, JSON.stringify(content, null, 2));
  }
}
