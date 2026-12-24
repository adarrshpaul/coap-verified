// Runs each built package the way its platform does. Needs: npm run build.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { cp, mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { decode, encode } from 'coap-verified';

process.env.COAP_TOKEN = 'secret';
const text = (s) => new TextEncoder().encode(s);
const request = encode({ code: '0.01', messageId: 1, options: [[11, text('me')]] });
const headers = { authorization: 'Bearer secret', 'coap-identity': 'sensor-1' };
const name = (bytes) => new TextDecoder().decode(decode(new Uint8Array(bytes)).payload);
const dir = await mkdtemp(join(tmpdir(), 'coap-'));

try {
  const { handler } = await import('./dist/aws/index.mjs');
  const event = {
    version: '2.0',
    headers,
    requestContext: { http: { method: 'POST' } },
    body: Buffer.from(request).toString('base64'),
    isBase64Encoded: true,
  };
  assert.equal(name(Buffer.from((await handler(event)).body, 'base64')), 'sensor-1');
  assert.equal((await handler({ ...event, headers: {} })).statusCode, 401);
  console.log('ok   aws');

  // Azure supplies @azure/functions-core. This copy records what the package registers.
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
  const { meta, run } = globalThis.registered;
  const trigger = Object.values(meta.bindings).find((b) => /httpTrigger/i.test(b.type));
  assert.deepEqual([trigger.methods, trigger.authLevel], [['POST'], 'anonymous']);
  const azure = (h) =>
    run({ method: 'POST', headers: new Headers(h), arrayBuffer: async () => request.slice().buffer });
  assert.equal(name((await azure(headers)).body), 'sensor-1');
  assert.equal((await azure({})).status, 401);
  console.log('ok   azure');

  // The Google build installs functions-framework. It reads the body before our code.
  const port = 20000 + Math.floor(Math.random() * 20000);
  const args = ['--yes', '@google-cloud/functions-framework@5', '--target=coap', `--port=${port}`];
  const server = spawn('npx', [...args, '--source=dist/gcp'], { detached: true, stdio: 'ignore' });
  try {
    let reply;
    for (let i = 0; !reply && i < 300; i++) {
      await new Promise((resolve) => setTimeout(resolve, 100));
      const type = { 'content-type': 'application/octet-stream' };
      const init = { method: 'POST', headers: { ...headers, ...type }, body: request };
      reply = await fetch(`http://127.0.0.1:${port}/`, init).catch(() => undefined);
    }
    assert.equal(name(await reply.arrayBuffer()), 'sensor-1');
    assert.equal((await fetch(`http://127.0.0.1:${port}/`, { method: 'POST' })).status, 401);
    console.log('ok   gcp');
  } finally {
    process.kill(-server.pid);
  }
} finally {
  await rm(dir, { recursive: true, force: true });
}
