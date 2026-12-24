// What Cloudflare does to a UDP flow: a new address, an idle timeout, empty datagrams, bursts and a size limit.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { CoapApp, SecureApp, decode, encode, memoryStore } from '../dist/index.js';
import { serveUdp } from '../dist/udp.js';
import { DeviceRouter } from '../dist/workers-devices.js';
import { serveUdpFlow } from '../dist/workers-udp.js';

const text = (s) => new TextEncoder().encode(s);
let ran = 0;
const app = new CoapApp()
  .get('/large', () => new Uint8Array(5000).fill(7))
  .get('/slow', () => new Promise((r) => setTimeout(r, 30, 'late')))
  .post('/run', () => String(++ran))
  .post('/size', (r) => String(r.payload.length));

/** One flow, as Workers give it to `connect`. */
function open(options = {}) {
  const incoming = new TransformStream(undefined, { highWaterMark: 10_000 }, { highWaterMark: 10_000 });
  const outgoing = new TransformStream(undefined, { highWaterMark: 10_000 }, { highWaterMark: 10_000 });
  const socket = { protocol: 'udp', readable: incoming.readable, writable: outgoing.writable };
  const done = serveUdpFlow(app, { insecure: true, ...options })(socket);
  const input = incoming.writable.getWriter();
  const output = outgoing.readable.getReader();
  return {
    socket,
    done,
    send: (bytes) => input.write(bytes),
    receive: async (ms = 1000) => {
      let timer;
      const late = new Promise((r) => (timer = setTimeout(r, ms)));
      const got = await Promise.race([output.read(), late]);
      clearTimeout(timer);
      return got?.value;
    },
    // The idle timeout.
    end: async () => {
      await input.close();
      await done;
    },
  };
}
const message = (code, path, messageId, options = [], payload = new Uint8Array()) =>
  encode({ type: 'CON', code, messageId, token: Uint8Array.of(messageId), options: [[11, text(path)], ...options], payload });
const body = (m) => new TextDecoder().decode(m.payload);

test('UDP on Workers needs a clear choice, and only takes UDP', async () => {
  assert.throws(() => serveUdpFlow(app), /insecure/);
  assert.throws(() => serveUdpFlow(app, { insecure: false }), /insecure/);
  await assert.rejects(serveUdpFlow(app, { insecure: true })({ protocol: 'tcp' }), /not UDP/);
});

test('an empty datagram is not the end of the flow', async () => {
  const flow = open();
  for (const bytes of [new Uint8Array(), Uint8Array.of(0xff), new Uint8Array(), text('GET / HTTP/1.1')]) await flow.send(bytes);
  await flow.send(message('0.02', 'size', 1, [], text('abc')));
  let reply;
  do reply = decode(await flow.receive());
  while (reply.code === '0.00');
  assert.equal(body(reply), '3');
  await flow.end();
});

test('a repeated command in one flow runs one time', async () => {
  const flow = open();
  const before = ran;
  for (let i = 0; i < 5; i++) await flow.send(message('0.02', 'run', 9));
  const first = await flow.receive();
  for (let i = 0; i < 4; i++) assert.deepEqual(await flow.receive(), first);
  assert.equal(ran - before, 1);
  await flow.end();
});

test('the end of a flow in the middle of an upload does not join wrong parts', async () => {
  const block = (n, more) => [27, Uint8Array.of((n << 4) | (more ? 8 : 0) | 2)];
  const part = new Uint8Array(64);
  const first = open();
  for (const n of [0, 1]) {
    await first.send(message('0.02', 'size', n + 1, [block(n, true)], part));
    assert.equal(decode(await first.receive()).code, '2.31');
  }
  await first.end();
  // The network changes the port of the client. The upload continues at another copy of the Worker.
  const second = open();
  await second.send(message('0.02', 'size', 3, [block(2, false)], part));
  assert.equal(decode(await second.receive()).code, '4.08');
  // The client starts again, as RFC 7959 says.
  for (const n of [0, 1, 2]) await second.send(message('0.02', 'size', n + 4, [block(n, n < 2)], part));
  const replies = [];
  for (let i = 0; i < 3; i++) replies.push(decode(await second.receive()));
  assert.equal(body(replies[2]), '192');
  await second.end();
});

test('two flows do not share anything', async () => {
  const [a, b] = [open(), open()];
  await a.send(message('0.02', 'size', 1, [], text('a')));
  await b.send(message('0.02', 'size', 1, [], text('four')));
  assert.equal(body(decode(await b.receive())), '4');
  assert.equal(body(decode(await a.receive())), '1');
  await Promise.all([a.end(), b.end()]);
});

test('each datagram is below the limit of Spectrum', async () => {
  const flow = open();
  let echo = [];
  let size = 0;
  for (let n = 0, id = 1; size < 5000; id++) {
    assert.ok(id < 200, 'the download does not end');
    await flow.send(message('0.01', 'large', id, [[23, Uint8Array.of(...(n > 15 ? [n >> 4] : []), ((n & 15) << 4) | 6)], ...echo]));
    const bytes = await flow.receive();
    assert.ok(bytes.length < 1200, `${bytes.length} bytes`);
    const reply = decode(bytes);
    const challenge = reply.options.find(([k]) => k === 252);
    if (echo.length === 0 && challenge) {
      echo = [challenge];
      continue;
    }
    assert.equal(reply.code, '2.05');
    size += reply.payload.length;
    n++;
  }
  assert.equal(size, 5000);
  await flow.end();
});

test('a burst gets each answer', async () => {
  const flow = open();
  const count = 200;
  for (let i = 1; i <= count; i++) {
    const token = Uint8Array.of(i >> 8, i);
    await flow.send(encode({ type: 'CON', code: '0.02', messageId: i, token, options: [[11, text('size')]], payload: new Uint8Array(i) }));
  }
  const seen = new Map();
  for (let i = 0; i < count; i++) {
    const m = decode(await flow.receive());
    seen.set((m.token[0] << 8) | m.token[1], body(m));
  }
  for (let i = 1; i <= count; i++) assert.equal(seen.get(i), String(i));
  await flow.end();
});

test('a flow that ends during a handler closes without an error', async (t) => {
  const errors = t.mock.method(console, 'error', () => {});
  const flow = open();
  await flow.send(message('0.01', 'slow', 1));
  await flow.end();
  assert.equal(flow.socket.writable.locked, false);
  await new Promise((r) => setTimeout(r, 60));
  assert.equal(errors.mock.callCount(), 0);
});

test('a client that is gone does not stop the server', async () => {
  const writable = new WritableStream({ write: () => Promise.reject(new Error('gone')) });
  async function* readable() {
    yield message('0.02', 'run', 1);
    await new Promise((r) => setTimeout(r, 20));
    yield message('0.02', 'run', 2);
    await new Promise((r) => setTimeout(r, 20));
  }
  const before = ran;
  await serveUdpFlow(app, { insecure: true })({ readable: readable(), writable });
  assert.equal(ran - before, 2);
});

test('a long flow ends before the call limit of the platform, and each request in it has an answer', async () => {
  const flow = open({ maxRequests: 3 });
  const paths = ['run', 'run', 'slow'];
  for (let i = 0; i < 3; i++) {
    await flow.send(message(paths[i] === 'slow' ? '0.01' : '0.02', paths[i], i + 1));
    // A repetition is not a new request. The last one comes too late for this flow.
    await flow.send(message(paths[i] === 'slow' ? '0.01' : '0.02', paths[i], i + 1)).catch(() => {});
  }
  // Nobody closed the input: the handler returns, and the next packet starts a new flow.
  await flow.done;
  const codes = new Map();
  for (let r; (r = await flow.receive(50)); ) codes.set(decode(r).messageId, decode(r).code);
  assert.deepEqual([...codes].sort(), [[1, '2.04'], [2, '2.04'], [3, '2.05']]);
});

test('an app with end-to-end encryption needs no other choice', async () => {
  const store = memoryStore();
  const secure = new SecureApp(app, { keys: () => undefined, store });
  assert.doesNotThrow(() => serveUdpFlow(secure));
  const server = await serveUdp(secure, { host: '0.0.0.0', port: 0 });
  server.close();
});

test('the router asks for the device before it makes an object', async () => {
  let made = 0;
  const namespace = { idFromName: (n) => n, get: () => (made++, { answer: async () => ({ code: 0x44, options: [], payload: new Uint8Array() }) }) };
  const router = new DeviceRouter({ namespace: () => namespace, isKnown: async (kid) => kid[0] === 1 });
  const ask = async (options) => decode(await router.handle(encode({ code: '0.02', options, payload: Uint8Array.of(1) }))).code;
  assert.equal(await ask([]), '4.01');
  assert.equal(await ask([[9, Uint8Array.of(0x09, 0, 2)]]), '4.01', 'an unknown device');
  assert.equal(await ask([[9, Uint8Array.of(0xff)]]), '4.01', 'a damaged option');
  assert.equal(made, 0);
  assert.equal(await ask([[9, Uint8Array.of(0x09, 0, 1)]]), '2.04');
  assert.equal(made, 1);
});
