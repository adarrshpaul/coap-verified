// Uploads in blocks and Observe with OSCORE, when each message can arrive at a different instance.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { CoapApp, CoapResponse, SecureApp, decode, encode, memoryStore } from 'coap-verified';
import { OscoreKeys } from '../wasm/init.node.js';

const SECRET = Uint8Array.from({ length: 16 }, (_, i) => i + 1);
const none = new Uint8Array();
const text = (b) => new TextDecoder().decode(b);
const KID = Buffer.from('door');
const [OBSERVE, PATH, BLOCK2, BLOCK1, TAG] = [6, 11, 23, 27, 292];

function device() {
  const mine = new OscoreKeys(SECRET, none, KID, Uint8Array.of(0x53), undefined);
  let id = 0;
  return {
    make(path, { payload = none, code = '0.03', options = [] } = {}) {
      const all = [[PATH, Buffer.from(path)], ...options];
      return mine.request(encode({ code, messageId: ++id, token: Uint8Array.of(id), options: all, payload }));
    },
    block(path, body, num, { tag, size = 512 } = {}) {
      const szx = Math.log2(size) - 4;
      const part = body.subarray(num * size, (num + 1) * size);
      const more = (num + 1) * size < body.length;
      const value = (num << 4) | (more ? 8 : 0) | szx;
      const wide = value > 0xffff ? [value >> 16, (value >> 8) & 255, value & 255] : value > 255 ? [value >> 8, value & 255] : [value];
      const options = [[BLOCK1, Uint8Array.from(wide)]];
      if (tag) options.push([TAG, Buffer.from(tag)]);
      return this.make(path, { payload: part, options });
    },
    read: (request, reply) => decode(mine.response(request.binding, reply)),
    /** A notification as the push function gets it. */
    notified: (request, { code, options, payload }) =>
      decode(mine.response(request.binding, encode({ code: `${code >> 5}.${String(code & 31).padStart(2, '0')}`, options, payload }))),
  };
}

const keys = (kid) => (text(kid) === 'door' ? { name: 'front-door', masterSecret: SECRET } : undefined);
const body = (n, seed = 1) => Uint8Array.from({ length: n }, (_, i) => (i * 7 + seed * 31 + (i >> 8)) & 255);

function setup({ store = memoryStore(), count = 3, ...options } = {}) {
  const got = [];
  const make = () =>
    new SecureApp(new CoapApp().put('/fw', (r) => void got.push(r.payload)).put('/cfg', (r) => void got.push(r.payload)), { keys, store, ...options });
  return { got, store, apps: Array.from({ length: count }, make) };
}

test('each block of an upload arrives at a different instance, two times', async () => {
  for (const [length, size] of [[513, 512], [5000, 512], [1024, 512], [100, 16], [65536, 512], [65536, 1024]]) {
    const { got, apps } = setup();
    const door = device();
    const all = body(length);
    const count = Math.ceil(length / size);
    for (let i = 0; i < count; i++) {
      const r = door.block('fw', all, i, { size });
      const [a, b] = await Promise.all([apps[i % 3].handle(r.bytes), apps[(i + 1) % 3].handle(r.bytes)]);
      assert.deepEqual(a, b);
      assert.equal(door.read(r, a).code, i + 1 < count ? '2.31' : '2.04');
    }
    assert.equal(got.length, 1, 'the handler runs one time');
    assert.deepEqual(got[0], all);
  }
});

test('a block that the device sends again with new encryption counts one time', async () => {
  const { got, apps } = setup();
  const door = device();
  const all = body(2000);
  for (const i of [0, 1, 1, 1, 2, 2, 3]) {
    const r = door.block('fw', all, i);
    assert.match(door.read(r, await apps[i % 3].handle(r.bytes)).code, i < 3 ? /2.31/ : /2.04/);
  }
  assert.deepEqual(got, [all]);
});

test('blocks of two uploads never mix', async () => {
  const [one, two] = [body(1500, 1), body(1500, 2)];
  const cases = {
    'different Request-Tag': (d, w, i) => d.block('fw', w ? two : one, i, { tag: w ? 'b' : 'a' }),
    'different path': (d, w, i) => d.block(w ? 'cfg' : 'fw', w ? two : one, i),
    'different size': (d, w, i) => d.block('fw', w ? two : one, i, { size: w ? 256 : 512 }),
  };
  for (const [name, make] of Object.entries(cases)) {
    const { got, apps } = setup();
    const door = device();
    const codes = [];
    for (let i = 0; i < 3; i++) {
      for (const which of [0, 1]) {
        const r = make(door, which, i);
        codes.push(door.read(r, await apps[(i + which) % 3].handle(r.bytes)).code);
      }
    }
    assert.ok(codes.includes('4.08'), name);
    for (const g of got) assert.ok([one, two].some((w) => Buffer.compare(g, w) === 0), name);
  }
});

test('an upload that starts in the middle, jumps or is too large', async () => {
  const { got, apps: [app] } = setup({ maxBody: 1024 });
  const door = device();
  const code = async (r) => door.read(r, await app.handle(r.bytes)).code;
  assert.equal(await code(door.block('fw', body(1000), 1)), '4.08');
  assert.equal(await code(door.block('fw', body(1000, 3), 0)), '2.31');
  assert.equal(await code(door.block('fw', body(5000), 2)), '4.13');
  assert.equal(await code(door.block('fw', body(1000, 3), 1)), '4.08', 'a refused block ends the upload');
  // Too short for its number.
  const short = door.make('fw', { payload: body(100), options: [[BLOCK1, Uint8Array.of(8 | 5)]] });
  assert.equal(await code(short), '4.00');
  // Many small blocks would need many records.
  assert.equal(await code(door.block('fw', body(16 * 200), 130, { size: 16 })), '4.13');
  assert.deepEqual(got, []);
});

test('a stopped instance writes a block late, over a block of the next upload', async () => {
  const inner = memoryStore();
  let hold;
  const slow = { load: (k) => inner.load(k), save: async (k, ...a) => (k.endsWith('-block-1') && hold && (await hold), inner.save(k, ...a)) };
  const { got, apps: [app] } = setup({ store: inner });
  const { apps: [late] } = setup({ store: slow });
  const door = device();
  const send = async (r, a = app) => door.read(r, await a.handle(r.bytes)).code;
  const [old, next] = [body(1500, 1), body(1500, 2)];
  await send(door.block('fw', old, 0));
  let go;
  hold = new Promise((done) => (go = done));
  const waiting = late.handle(door.block('fw', old, 1).bytes);
  await send(door.block('fw', next, 0));
  await send(door.block('fw', next, 1));
  go();
  await waiting;
  const last = await send(door.block('fw', next, 2));
  // Whoever wins, the handler never sees a mixture.
  if (last === '2.04') assert.deepEqual(got, [next]);
  else assert.deepEqual([last, got], ['4.08', []]);
});

// The attacker cannot read or change anything, only hold messages back. Both uploads go to the same
// path without a Request-Tag. The device sends block n+1 only after the answer to block n.
for (const held of [0, 1, 2]) {
  for (const moment of [1, 2, 3]) {
    test(`block ${held} of an old upload arrives after block ${moment - 1} of the next one`, async () => {
      const { got, apps } = setup();
      const door = device();
      const [old, next] = [body(1500, 1), body(1500, 2)];
      const send = async (r, i) => door.read(r, await apps[i % 3].handle(r.bytes)).code;
      for (let i = 0; i < held; i++) assert.equal(await send(door.block('fw', old, i), i), '2.31');
      const kept = door.block('fw', old, held);
      const codes = [];
      for (let i = 0; i < 3; i++) {
        codes.push(await send(door.block('fw', next, i), i));
        if (i + 1 === moment) {
          const late = await send(kept, i + 1);
          // After the end of the new upload, a first block can start one that nobody continues.
          assert.equal(late, moment === 3 && held === 0 ? '2.31' : '4.08');
        }
      }
      assert.deepEqual(codes, ['2.31', '2.31', '2.04'], 'the attack does not stop the new upload');
      assert.deepEqual(got, [next]);
    });
  }
}

test('the store cannot read the blocks, and changed blocks are refused', async () => {
  const { store, got, apps: [app] } = setup();
  const rows = [];
  const save = store.save.bind(store);
  store.save = (k, data, v) => (rows.push([k, data]), save(k, data, v));
  const door = device();
  const secret = Buffer.from('the-secret-text!'.repeat(80));
  const send = async (i) => {
    const r = door.block('fw', secret, i);
    return door.read(r, await app.handle(r.bytes)).code;
  };
  await send(0);
  await send(1);
  assert.ok(rows.some(([k]) => k.endsWith('-block-1')));
  for (const [, data] of rows) {
    assert.ok(!data.includes(Buffer.from('the-secret').toString('hex')) && !data.includes('the-secret'));
  }
  const [place, data] = rows.find(([k]) => k.endsWith('-block-0'));
  const { version } = await store.load(place);
  await save(place, (data[0] === '0' ? '1' : '0') + data.slice(1), version);
  assert.equal(await send(2), '4.08');
  assert.deepEqual(got, []);
});

function lamp(options = {}) {
  const store = options.store ?? memoryStore();
  const state = { value: 'off', pushed: [], open: true };
  const push = (target, m) => (state.open && state.pushed.push([target, m]), state.open);
  const make = () =>
    new SecureApp(
      new CoapApp()
        .get('/lamp', () => state.value, { obs: true })
        .get('/fixed', () => 'x')
        .get('/gone', () => (state.gone ? new CoapResponse(null, { code: '4.04' }) : 'here'), { obs: true }),
      { keys, store, push, ...options },
    );
  return { state, store, apps: [make(), make(), make()] };
}

const watch = (door, path, value = none) => door.make(path, { code: '0.01', options: [[OBSERVE, value]] });
const raw = async (app, r, target) => {
  const m = decode(r.bytes);
  const answer = await app.answer({ kind: 'request', method: 1, path: [], query: [], options: m.options, payload: m.payload, ...codeOf(m) }, target);
  return answer;
};
const codeOf = (m) => ({ method: Number(m.code.split('.')[1]) });
const observeOf = (m) => m.options.find(([n]) => n === OBSERVE);

test('Observe: any instance sends the next notification, and no number repeats', async () => {
  const { state, apps } = lamp();
  const door = device();
  const r = watch(door, 'lamp');
  const first = door.notified(r, await raw(apps[0], r, 'c1'));
  assert.deepEqual([first.code, text(first.payload), Boolean(observeOf(first))], ['2.05', 'off', true]);
  for (const [i, value] of ['on', 'dim', 'off'].entries()) {
    state.value = value;
    assert.equal(await apps[i].notify(KID, '/lamp'), 1);
    const [target, m] = state.pushed.pop();
    assert.equal(target, 'c1');
    assert.equal(text(door.notified(r, m).payload), value);
  }
  // Ten at the same moment, from three instances.
  await Promise.all(Array.from({ length: 10 }, (_, i) => apps[i % 3].notify(KID, '/lamp')));
  const numbers = state.pushed.map(([, m]) => Buffer.from(m.options.find(([n]) => n === 9)[1]).toString('hex'));
  assert.equal(numbers.length, 10);
  assert.equal(new Set(numbers).size, 10);
  assert.equal(await apps[0].notify(KID, '/other'), 0);
  assert.equal(await apps[0].notify(Buffer.from('nobody'), '/lamp'), 0);
});

test('Observe ends: by the device, by a closed connection, by a missing resource, by removal', async () => {
  const { state, apps: [app, other] } = lamp();
  const door = device();
  const start = async (path, target) => {
    const r = watch(door, path);
    return door.notified(r, await raw(app, r, target));
  };
  await start('lamp', 'c1');
  await start('lamp', 'c2');
  assert.equal(await other.notify(KID, '/lamp'), 2);
  await raw(other, watch(door, 'lamp', Uint8Array.of(1)), 'c1');
  assert.equal(await app.notify(KID, '/lamp'), 1);
  state.open = false;
  assert.equal(await app.notify(KID, '/lamp'), 0);
  state.open = true;
  assert.equal(await app.notify(KID, '/lamp'), 0, 'a closed connection is forgotten');

  await start('gone', 'c3');
  state.gone = true;
  assert.equal(await app.notify(KID, '/gone'), 1, 'the device learns that the resource is gone');
  assert.equal(await app.notify(KID, '/gone'), 0);

  await start('lamp', 'c4');
  await app.forget(KID, 'c4');
  assert.equal(await app.notify(KID, '/lamp'), 0);
  await start('lamp', 'c5');
  await app.revoke(KID);
  assert.equal(await app.notify(KID, '/lamp'), 0);
});

test('Observe is refused without a way back, and for a resource that is not observable', async () => {
  const { apps: [app], store } = lamp();
  const door = device();
  for (const [path, target] of [['lamp', undefined], ['fixed', 'c1']]) {
    const r = watch(door, path);
    const m = door.notified(r, await raw(app, r, target));
    assert.deepEqual([m.code, observeOf(m)], ['2.05', undefined]);
  }
  assert.equal(await app.notify(KID, '/fixed'), 0);
  const { apps: [silent] } = lamp({ store, push: undefined });
  const r = watch(door, 'lamp');
  assert.equal(observeOf(door.notified(r, await raw(silent, r, 'c1'))), undefined);
});

test('a device cannot fill the store with observations', async () => {
  const { store, apps: [app] } = lamp();
  let largest = 0;
  const save = store.save.bind(store);
  store.save = (k, data, v) => ((largest = Math.max(largest, data.length)), save(k, data, v));
  const door = device();
  for (let i = 0; i < 30; i++) await raw(app, watch(door, 'lamp'), `connection-${i}`);
  assert.equal(await app.notify(KID, '/lamp'), 8);
  assert.ok(largest < 20_000, `${largest}`);
});

test('a large answer goes out in blocks that fit', async () => {
  const all = body(1300);
  const app = new SecureApp(new CoapApp().get('/log', () => all), { keys, store: memoryStore() });
  const door = device();
  const parts = [];
  for (let i = 0, more = true; more; i++) {
    const r = door.make('log', { code: '0.01', options: [[BLOCK2, Uint8Array.of((i << 4) | 5)]] });
    const m = door.read(r, await app.handle(r.bytes));
    parts.push(m.payload);
    more = Boolean(m.options.find(([n]) => n === BLOCK2)[1].at(-1) & 8);
  }
  assert.deepEqual(new Uint8Array(Buffer.concat(parts)), all);
});

test('large answers to commands wait in the store, and a command runs one time', async () => {
  let runs = 0;
  let largest = 0;
  const inner = memoryStore();
  const store = { ...inner, save: (k, data, v) => ((largest = Math.max(largest, data.length)), inner.save(k, data, v)) };
  const handler = (r) => (runs++, body(Number(r.params.n)));
  const apps = [0, 1].map(() => new SecureApp(new CoapApp().post('/log/:n', handler), { keys, store }));
  const door = device();
  const ask = async (n, num, instance = 0) => {
    const options = [[PATH, Buffer.from(`${n}`)], [BLOCK2, num ? Uint8Array.of((num << 4) | 5) : Uint8Array.of(5)]];
    const r = door.make('log', { code: '0.02', options });
    return door.read(r, await apps[instance].handle(r.bytes));
  };
  assert.equal((await ask(1000, 1)).code, '4.08');
  assert.equal(runs, 0);
  assert.equal((await ask(1000, 0)).payload.length, 512);
  // Another instance has the rest.
  assert.deepEqual((await ask(1000, 1, 1)).payload, body(1000).slice(512));
  assert.equal(runs, 1);
  // Requests for the next blocks do not use up the places.
  for (let i = 0; i < 8; i++) await ask(7900, i);
  await ask(1000, 0);
  assert.equal((await ask(7900, 8)).code, '2.04');
  runs = 1;
  for (let i = 0; i < 9; i++) await ask(7900, 0);
  assert.equal((await ask(1000, 1)).code, '4.08');
  assert.equal(runs, 10);
  assert.ok(largest < 20_000, `${largest}`);
});

test('a missing secret is an error', () => {
  const options = { keys: () => undefined, store: memoryStore() };
  assert.throws(() => new SecureApp(new CoapApp(), { ...options, token: undefined }), /token is empty/);
  new SecureApp(new CoapApp(), options);
});

test('the revocation of a device without keys is an error', async () => {
  const app = new SecureApp(new CoapApp(), { keys: () => undefined, store: memoryStore() });
  await assert.rejects(app.revoke(Uint8Array.of(1)), /before you delete/);
});
