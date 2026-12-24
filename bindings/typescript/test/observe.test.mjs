import assert from 'node:assert/strict';
import { createSocket } from 'node:dgram';
import { once } from 'node:events';
import { test } from 'node:test';
import { CoapApp, decode, encode } from '../dist/index.js';
import { serveUdp } from '../dist/udp.js';

let value = 0;
const app = new CoapApp()
  .get('/counter', () => String(value), { obs: true, rt: 'count' })
  .get('/plain', () => 'x');
const text = (s) => new TextEncoder().encode(s);
const get = (path, messageId, ...options) =>
  encode({ type: 'CON', code: '0.01', messageId, token: Uint8Array.of(messageId), options: [...options, [11, text(path)]] });
const number = (m) => m.options.find(([n]) => n === 6)?.[1].reduce((n, b) => n * 256 + b, 0);

test('notify sends the new state to observers', async () => {
  const server = await serveUdp(app, { port: 0 });
  const client = createSocket('udp4');
  client.connect(server.port, '127.0.0.1');
  await once(client, 'connect');
  const receive = async () => decode((await once(client, 'message', { signal: AbortSignal.timeout(5000) }))[0]);
  try {
    client.send(get('plain', 1, [6, new Uint8Array()]));
    assert.equal(number(await receive()), undefined);
    // An observation needs a proof of the address (RFC 9175).
    client.send(get('counter', 2, [6, new Uint8Array()]));
    const challenge = await receive();
    assert.equal(number(challenge), undefined);
    const echo = challenge.options.find(([n]) => n === 252);
    client.send(get('counter', 3, [6, new Uint8Array()], echo));
    const first = await receive();
    value = 7;
    const [second] = await Promise.all([receive(), server.notify('/counter')]);
    assert.equal(new TextDecoder().decode(second.payload), '7');
    assert.deepEqual(second.token, first.token);
    assert.ok(number(second) > number(first));
    // A Reset ends the observation.
    client.send(encode({ type: 'RST', code: '0.00', messageId: second.messageId }));
    await new Promise((r) => setTimeout(r, 100));
    let more = 0;
    client.on('message', () => more++);
    await server.notify('/counter');
    await new Promise((r) => setTimeout(r, 100));
    assert.equal(more, 0);
  } finally {
    client.close();
    server.close();
  }
});

test('discovery, stateless calls and No-Response', async () => {
  const core = encode({ type: 'CON', code: '0.01', messageId: 1, options: [[11, text('.well-known')], [11, text('core')]] });
  assert.match(new TextDecoder().decode(decode(await app.handle(core)).payload), /<\/counter>;obs;rt="count"/);
  assert.equal(number(decode(await app.handle(get('counter', 1, [6, new Uint8Array()])))), undefined);
  const quiet = encode({ type: 'NON', code: '0.01', messageId: 1, options: [[11, text('plain')], [258, Uint8Array.of(2)]] });
  assert.equal(await app.handle(quiet), undefined);
});
