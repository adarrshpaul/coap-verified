// Handlers that call the server again, or that give an invalid answer.
import assert from 'node:assert/strict';
import { createSocket } from 'node:dgram';
import test from 'node:test';

import { CoapApp, CoapResponse } from '../dist/index.js';
import { serveUdp } from '../dist/udp.js';

/** Sends one datagram. Returns the answer, or null after 700 ms. */
function ask(port, bytes) {
  return new Promise((resolve) => {
    const socket = createSocket('udp4');
    const end = (value) => {
      clearTimeout(timer);
      socket.close();
      resolve(value);
    };
    const timer = setTimeout(() => end(null), 700);
    socket.on('message', end);
    socket.send(bytes, port, '127.0.0.1');
  });
}

const request = (method, id, path) => Buffer.from([0x40, method, 0, id, 0xb0 + path.length, ...Buffer.from(path)]);

test('a handler can call notify and close', async () => {
  const app = new CoapApp();
  app.get('/x', () => 'v', { obs: true });
  app.put('/x', async () => {
    await server.notify('/x');
    return 'ok';
  });
  app.post('/x', () => {
    server.close();
    return 'bye';
  });
  const server = await serveUdp(app, { port: 0 });
  const reply = await ask(server.port, request(3, 1, 'x'));
  assert.equal(reply?.[1], 0x44);
  await ask(server.port, request(2, 2, 'x'));
  server.close(); // The second time does nothing.
  await server.notify('/x');
});

test('an invalid answer of a handler gives 5.00, not silence', async (t) => {
  t.mock.method(console, 'error', () => {});
  const app = new CoapApp();
  const bad = {
    a: () => new CoapResponse('x', { options: [[70000, new Uint8Array()]] }),
    b: () => new CoapResponse('x', { options: [[-1, new Uint8Array()]] }),
    c: () => new CoapResponse('x', { options: [[4, 'text']] }),
    d: () => new CoapResponse('x', { code: '9.99' }),
    e: () => new CoapResponse('x', { options: [[4, new Uint8Array(70000)]] }),
    f: () => 10n,
  };
  for (const [name, handler] of Object.entries(bad)) app.get(`/${name}`, handler);
  const server = await serveUdp(app, { port: 0 });
  try {
    for (const [i, name] of Object.keys(bad).entries()) {
      const reply = await ask(server.port, request(1, i + 1, name));
      assert.equal(reply?.[1], 0xa0, `${name}: ${reply?.toString('hex')}`);
    }
  } finally {
    server.close();
  }
});
