import assert from 'node:assert/strict';
import { createSocket } from 'node:dgram';
import { once } from 'node:events';
import { test } from 'node:test';
import { CoapApp, decode, encode } from 'coap-verified';
import { serveUdp } from 'coap-verified/udp';

const raw = (method, path) => ({
  kind: 'request',
  method,
  path: path.split('/'),
  query: [],
  options: [],
  payload: new Uint8Array(),
});

test('authorize runs before each handler and fails closed', async () => {
  let calls = 0;
  const run = () => (calls++, 'ok');
  // Only the device "admin" can write. Everybody can read, but not the list of resources.
  const app = new CoapApp({
    authorize: (r) => {
      if (r.path === '/crash') throw new Error('rule failed');
      if (r.path === '/none') return undefined;
      return (r.method === 'GET' && r.path !== '/.well-known/core') || r.identity === 'admin';
    },
  });
  for (const path of ['/lock', '/crash', '/none']) app.get(path, run).put(path, run);
  const cases = [
    [1, 'lock', undefined, '2.05'],
    [3, 'lock', undefined, '4.03'],
    [3, 'lock', 'sensor', '4.03'],
    [3, 'lock', 'admin', '2.04'],
    [1, '.well-known/core', undefined, '4.03'],
    [1, '.well-known/core', 'admin', '2.05'],
    [1, 'unknown', 'sensor', '4.04'],
    [1, 'crash', 'admin', '5.00'],
    [1, 'none', 'admin', '4.03'],
  ];
  for (const [method, path, identity, code] of cases) {
    const before = calls;
    assert.equal((await app.dispatch(raw(method, path), identity)).code, code, `${method} ${path}`);
    assert.equal(calls - before, path === 'lock' && code < '3' ? 1 : 0);
  }
});

test('discovery can be off', async () => {
  const app = new CoapApp({ discovery: false }).get('/secret', () => 'x');
  assert.equal((await app.dispatch(raw(1, '.well-known/core'))).code, '4.04');
});

test('a plain server on the network needs a clear choice', async () => {
  for (const host of ['0.0.0.0', '::', '192.0.2.1', '127.evil.test']) {
    await assert.rejects(serveUdp(new CoapApp(), { host, port: 0 }), /insecure/);
  }
});

test('UDP does not amplify', async () => {
  const server = await serveUdp(new CoapApp().get('/large', () => 'x'.repeat(1000)), { port: 0 });
  const socket = createSocket('udp4');
  const ask = async (messageId, extra) => {
    const options = [[11, new TextEncoder().encode('large')], ...extra];
    socket.send(encode({ code: '0.01', messageId, options }), server.port, '127.0.0.1');
    const [bytes] = await once(socket, 'message');
    return [bytes.length, decode(bytes)];
  };
  try {
    const [size, first] = await ask(1, []);
    assert.ok(size <= 136);
    assert.equal(first.payload.length, 64);
    const [, second] = await ask(2, [first.options.find(([n]) => n === 252)]);
    assert.equal(second.payload.length, 1000);
  } finally {
    socket.close();
    server.close();
  }
});

test('a missing secret does not open the function', () => {
  for (const token of [undefined, null, '']) assert.throws(() => new CoapApp({ token }), /token is empty/);
  new CoapApp({});
});

test('a body above the limit is not read to its end', async () => {
  let given = 0;
  const body = new ReadableStream({ pull: (c) => (given++ < 100 ? c.enqueue(new Uint8Array(1024 * 1024)) : c.close()) });
  const app = new CoapApp();
  const r = await app.fetch(new Request('http://x/', { method: 'POST', body, duplex: 'half' }));
  assert.equal(r.status, 413);
  assert.ok(given < 10, `${given}`);
  const large = { method: 'POST', headers: new Headers({ 'content-length': '3000000' }), arrayBuffer: () => assert.fail('read') };
  assert.equal((await app.azure(large)).status, 413);
});

test('JSON that is not valid is a fault of the client, and each link attribute comes one time', async () => {
  const app = new CoapApp().post('/a', (r) => r.json(), { rt: 'x', title: 'A' }).get('/a', () => 1, { rt: 'x y', title: 'B', obs: true });
  // A link has no spaces and only ASCII.
  app.get('/küche 1/<x>', () => 1);
  const ask = (method, path, payload = '') => app.dispatch({ method, path, query: [], options: [], payload: Buffer.from(payload) });
  assert.equal((await ask(2, ['a'], '{')).code, '4.00');
  assert.equal((await ask(1, ['.well-known', 'core'])).text(), '</a>;rt="x y";title="A";obs,</k%C3%BCche%201/%3Cx%3E>');
});
