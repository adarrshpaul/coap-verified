// CoAP over WebSockets with OSCORE: a server reaches a device that sends nothing.
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { test } from 'node:test';
import { CoapApp, SecureApp, memoryStore } from 'coap-verified';
import { WebPubSubDevices } from 'coap-verified/web-pubsub';
import { DeviceRouter } from 'coap-verified/workers-devices';
import { DeviceSockets } from 'coap-verified/workers-sockets';
import { wsDevice } from './ws-device.mjs';

const secrets = { door: 1, lamp: 2 };
const keys = (kid) => {
  const n = secrets[Buffer.from(kid).toString()];
  return n && { name: Buffer.from(kid).toString(), masterSecret: new Uint8Array(16).fill(n) };
};
const device = (name) => wsDevice(name, new Uint8Array(16).fill(secrets[name] ?? 9));
const hexOf = (s) => Buffer.from(s).toString('hex');

/** `ctx` and the sockets of a Durable Object. `sleep` forgets everything in memory. */
function runtime() {
  const open = [];
  class Socket {
    readyState = 1;
    sent = [];
    send(b) {
      assert.equal(this.readyState, 1);
      this.sent.push(new Uint8Array(b));
    }
    close(code) {
      this.readyState = 3;
      this.code = code;
    }
    serializeAttachment(a) {
      this.saved = structuredClone(a);
    }
    deserializeAttachment() {
      return structuredClone(this.saved ?? null);
    }
  }
  const last = [];
  globalThis.WebSocketPair = class {
    constructor() {
      this[0] = {};
      this[1] = new Socket();
      last.push(this[1]);
    }
  };
  return {
    last: () => last.at(-1),
    ctx: {
      acceptWebSocket: (ws, tags) => open.push([ws, tags]),
      getWebSockets: (tag) => open.filter(([, t]) => tag === undefined || t.includes(tag)).map(([ws]) => ws),
    },
  };
}

// Node does not allow the status 101.
const RealResponse = globalThis.Response;
globalThis.Response = class extends RealResponse {
  constructor(body, init) {
    super(body, init?.status === 101 ? { ...init, status: 200 } : init);
  }
};

function object(store = memoryStore()) {
  const { ctx, last } = runtime();
  const state = { value: 'one' };
  const make = () => {
    const sockets = new DeviceSockets(ctx);
    const app = new CoapApp().get('/target', () => state.value, { obs: true }).put('/x', () => 'x');
    return { sockets, app: new SecureApp(app, { keys, store, push: sockets.push }) };
  };
  const o = { state, store, ...make(), wake: () => Object.assign(o, make()) };
  o.connect = (query = `kid=${hexOf('door')}`, protocol = 'coap') => {
    const headers = { upgrade: 'websocket', 'sec-websocket-protocol': protocol };
    const r = o.sockets.accept(new Request(`https://gw/.well-known/coap?${query}`, { headers }));
    return r.status === 200 ? last() : r.status;
  };
  o.send = (ws, bytes) => o.sockets.message(o.app, ws, Uint8Array.from(bytes).buffer);
  return o;
}

test('a notification reaches a quiet device, also after the object slept', async () => {
  const o = object();
  const door = device('door');
  const ws = o.connect();
  assert.deepEqual([...ws.sent.shift()], [0, 0xe1], 'the settings message comes first');
  const r = door.observe('target');
  await o.send(ws, r.bytes);
  assert.equal(door.read(r, ws.sent.shift()).text, 'one');
  for (const value of ['two', 'three']) {
    o.wake();
    o.state.value = value;
    assert.equal(await o.app.notify(Buffer.from('door'), '/target'), 1);
    const m = door.read(r, ws.sent.shift());
    assert.deepEqual([m.code, m.text, m.observe], ['2.05', value, true]);
  }
  await o.sockets.closed(o.app, ws);
  assert.equal(await o.app.notify(Buffer.from('door'), '/target'), 0);
  assert.equal(ws.sent.length, 0);
});

test('a large notification is a first block, and the device can read the rest', async () => {
  const o = object();
  const door = device('door');
  const ws = o.connect();
  ws.sent.shift();
  const r = door.observe('target');
  await o.send(ws, r.bytes);
  door.read(r, ws.sent.shift());
  o.state.value = 'v'.repeat(3000);
  assert.equal(await o.app.notify(Buffer.from('door'), '/target'), 1);
  const frame = ws.sent.shift();
  // RFC 8323 section 5.3.1: 1152 bytes, if the settings message says nothing else.
  assert.ok(frame.length <= 1152, `${frame.length}`);
  const m = door.read(r, frame);
  assert.ok(m.block2, 'says that more follows');
});

test('a message of a different device never runs in this object', async () => {
  const o = object();
  const ws = o.connect();
  ws.sent.shift();
  await o.send(ws, device('lamp').put('x', 'open').bytes);
  assert.deepEqual([ws.sent.length, ws.code], [0, 1000]);
  assert.equal(await o.store.load('nothing'), undefined);
  // And the same key ID with a different context.
  const other = o.connect(`kid=${hexOf('door')}&context=01`);
  other.sent.shift();
  await o.send(other, device('door').put('x', 'open').bytes);
  assert.deepEqual([other.sent.length, other.code], [0, 1000]);
});

test('strangers cannot push a real connection out, and cannot open many', async () => {
  const o = object();
  const door = device('door');
  const real = o.connect();
  await o.send(real, door.put('x', '1').bytes);
  const strangers = Array.from({ length: 50 }, () => o.connect());
  await o.send(strangers.at(-1), wsDevice('door', new Uint8Array(16)).put('x', '1').bytes);
  assert.equal(real.readyState, 1);
  assert.equal(strangers.filter((s) => s.readyState === 1).length, 4);
  // The device itself has a limit too: its old connections end.
  const own = [];
  for (let i = 0; i < 6; i++) {
    own.push(o.connect());
    await o.send(own[i], door.put('x', '1').bytes);
  }
  assert.deepEqual([real, ...own].map((s) => s.readyState), [3, 3, 3, 1, 1, 1, 1]);
});

test('bad connections and bad messages', async () => {
  const o = object();
  assert.equal(o.connect('kid=zz'), 400);
  assert.equal(o.connect('kid=1'), 400);
  assert.equal(o.connect(''), 400);
  assert.equal(o.connect(undefined, 'chat'), 400);
  const text = o.connect();
  await o.sockets.message(o.app, text, 'hello');
  assert.equal(text.code, 1003);
  const plain = o.connect();
  plain.sent.shift();
  await o.send(plain, Uint8Array.of(0x00, 0xe2));
  assert.equal(plain.sent.shift()[1], 0xe3, 'Ping gets Pong');
  await o.app.revoke(Buffer.from('door'));
  o.sockets.closeAll();
  assert.equal(plain.readyState, 3);
});

test('the router sends a WebSocket to the object of the device only if it is known', async () => {
  const made = [];
  const namespace = { idFromName: (n) => n, get: (id) => ({ fetch: async () => (made.push(id), new Response('object')) }) };
  const make = (more) =>
    new DeviceRouter({ namespace: () => namespace, isKnown: (kid) => Buffer.from(kid).toString() === 'door', token: 'secret-token', ...more });
  const ask = async (router, query) =>
    (await router.fetch(new Request(`https://gw/.well-known/coap${query}`, { headers: { upgrade: 'websocket', 'sec-websocket-protocol': 'coap' } }))).status;
  const router = make({ sockets: true });
  const door = hexOf('door');
  assert.equal(await ask(router, `?kid=${door.toUpperCase()}`), 200);
  assert.equal(await ask(router, `?kid=${hexOf('nobody')}`), 401);
  assert.equal(await ask(router, '?kid=..%2F'), 401);
  assert.equal(await ask(router, ''), 401, 'without an ID it needs the token');
  assert.equal(await ask(make({}), `?kid=${door}`), 401, 'only if the object has sockets');
  assert.deepEqual(made, [`none-${door}`]);
});

test('Azure Web PubSub: connect, observe, notify, disconnect', async () => {
  const sent = [];
  const alive = new Set(['c1']);
  const hub = new WebPubSubDevices({
    accessKeys: () => [undefined, 'key-one', 'key-two'],
    isKnown: (kid) => keys(kid) !== undefined,
    send: async (id, b) => alive.has(id) && Boolean(sent.push([id, b])),
  });
  let value = 'one';
  const app = new SecureApp(new CoapApp().get('/target', () => value, { obs: true }), { keys, store: memoryStore(), push: hub.push });
  const sign = (id, key = 'key-two') => `sha256=${'0'.repeat(64)},sha256=${createHmac('sha256', key).update(id).digest('hex')}`;
  const event = (type, body = '', headers = {}) => {
    const all = { 'ce-connectionId': 'c1', 'ce-type': `azure.webpubsub.${type}`, 'ce-signature': sign('c1'), 'ce-userId': `none-${hexOf('door')}`, ...headers };
    return hub.handle(app, new Request('https://f/api', { method: 'POST', headers: all, body }));
  };
  const connect = (query, subprotocols = ['coap']) => event('sys.connect', JSON.stringify({ query, subprotocols }));

  const asked = await hub.handle(app, new Request('https://f/api', { method: 'OPTIONS', headers: { 'WebHook-Request-Origin': 'x' } }));
  assert.deepEqual([asked.status, asked.headers['WebHook-Allowed-Origin']], [200, '*']);
  const ok = await connect({ kid: [hexOf('door')] });
  assert.deepEqual(JSON.parse(ok.body), { userId: `none-${hexOf('door')}`, subprotocol: 'coap' });
  assert.equal((await connect({ kid: [hexOf('nobody')] })).status, 401);
  assert.equal((await connect({ kid: [hexOf('door')] }, ['chat'])).status, 400);
  assert.equal((await connect({ kid: 'x' })).status, 400);
  assert.equal((await event('sys.connect', 'not json')).status, 400);
  for (const signature of ['', 'sha256=', sign('c2'), sign('c1', ''), sign('c1', 'undefined'), sign('c1', 'wrong')]) {
    assert.equal((await event('sys.connected', '', { 'ce-signature': signature })).status, 401, signature);
  }

  await event('sys.connected');
  assert.deepEqual(sent.shift(), ['c1', Uint8Array.of(0, 0xe1)]);
  const binary = { 'content-type': 'application/octet-stream' };
  const door = device('door');
  const r = door.observe('target');
  const first = await event('user.message', r.bytes, binary);
  assert.equal(door.read(r, first.body).text, 'one');
  value = 'two';
  assert.equal(await app.notify(Buffer.from('door'), '/target'), 1);
  assert.equal(door.read(r, sent.shift()[1]).text, 'two');
  assert.equal((await event('user.message', 'text', { 'content-type': 'text/plain' })).status, 400);
  assert.equal((await event('user.message', device('lamp').put('x', '1').bytes, binary)).status, 400, 'a different device');

  await event('sys.disconnected', '{}');
  assert.equal(await app.notify(Buffer.from('door'), '/target'), 0);
  // The event of the end was lost.
  await event('user.message', door.observe('target').bytes, binary);
  alive.clear();
  assert.equal(await app.notify(Buffer.from('door'), '/target'), 0);
  assert.equal(sent.length, 0);
});

test('a store that fails gives an answer on each kind of WebSocket', async (t) => {
  t.mock.method(console, 'error', () => {});
  const store = { ...memoryStore(), load: () => Promise.reject(new Error('no store')) };
  const o = object(store);
  const { bytes } = device('door').observe('target');
  const ws = o.connect();
  ws.sent.shift();
  await o.send(ws, bytes);
  assert.equal(ws.sent.shift()?.[1], 0xa0);

  // The WebSocket of `app.fetch`, without a Durable Object.
  const sent = [];
  let receive;
  globalThis.WebSocketPair = class {
    0 = {};
    1 = { accept() {}, send: (b) => sent.push(b), addEventListener: (_, f) => (receive = f) };
  };
  const headers = { upgrade: 'websocket', 'sec-websocket-protocol': 'coap' };
  await o.app.fetch(new Request('https://gw/.well-known/coap', { headers }), {});
  sent.shift();
  await receive({ data: Uint8Array.from(bytes).buffer });
  assert.equal(sent.shift()?.[1], 0xa0);
});
