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
      dependencies: { '@google-cloud/firestore': '^9.0.0', '@google-cloud/functions-framework': '^5.0.0' },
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
// With a name, for example `node build.mjs aws`, it builds only that cloud.
const only = process.argv[2];
for (const [cloud, extra] of Object.entries(files).filter(([cloud]) => !only || cloud === only)) {
  await build({
    entryPoints: [`${cloud}.mjs`],
    outfile: `dist/${cloud}/index.mjs`,
    bundle: true,
    format: 'esm',
    platform: 'node',
    target: 'node22',
    // The platform supplies these, or installs them from package.json.
    external: ['@azure/functions-core', '@aws-sdk/*', '@google-cloud/*'],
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
