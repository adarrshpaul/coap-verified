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
