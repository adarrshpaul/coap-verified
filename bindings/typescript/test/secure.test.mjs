// A device with OSCORE and several instances of the same app that share only a store.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { CoapApp, SecureApp, azureTableStore, decode, dynamoStore, encode, durableStore, firestoreStore, memoryStore } from 'coap-verified';
import { OscoreKeys } from '../wasm/init.node.js';

const SECRET = Uint8Array.from({ length: 16 }, (_, i) => i + 1);
const none = new Uint8Array();
const text = (b) => new TextDecoder().decode(b);
const sleep = (ms) => new Promise((done) => setTimeout(done, ms));

function device(kid = 'door', secret = SECRET) {
  const keys = new OscoreKeys(secret, none, Uint8Array.of(0x53), Buffer.from(kid), undefined);
  // The same function makes both sides: here the device sends.
  const mine = new OscoreKeys(secret, none, Buffer.from(kid), Uint8Array.of(0x53), undefined);
  keys.free();
  let id = 0;
  return {
    make(path, payload = none, code = '0.02') {
      const options = [[11, Buffer.from(path)]];
      const plain = encode({ code, messageId: ++id, token: Uint8Array.of(id), options, payload: Buffer.from(payload) });
      return mine.request(plain);
    },
    read: (request, reply) => decode(mine.response(request.binding, reply)),
  };
}

const find = (kid) => (text(kid) === 'door' ? { name: 'front-door', masterSecret: SECRET } : undefined);

function cluster(store, handler, options = {}) {
  return [0, 1, 2].map((n) => {
    const app = new CoapApp().post('/lock', (r) => handler(r, n)).get('/me', (r) => r.identity);
    return new SecureApp(app, { keys: find, store, ...options });
  });
}

// The rules of each cloud, as its documentation gives them. The CI job `stores` uses real emulators.
const failure = (fields) => Object.assign(new Error('refused'), fields);
const stores = {
  memory: () => memoryStore(),
  'Durable Object': () => {
    const rows = new Map();
    let last = Promise.resolve();
    return durableStore({
      get: async (k) => structuredClone(rows.get(k)),
      transaction(run) {
        const txn = { get: async (k) => rows.get(k), put: async (k, v) => void rows.set(k, v) };
        return (last = last.then(() => run(txn)));
      },
    });
  },
  DynamoDB: () => {
    const rows = new Map();
    return dynamoStore({
      async getItem({ Key, ConsistentRead }) {
        assert.equal(ConsistentRead, true);
        return { Item: structuredClone(rows.get(Key.id.S)) };
      },
      async putItem({ Item, ConditionExpression: c, ExpressionAttributeValues: v }) {
        const old = rows.get(Item.id.S);
        const ok = c === 'attribute_not_exists(id)' ? !old : c === '#v = :old' && old?.version.N === v[':old'].N;
        if (!ok) throw failure({ name: 'ConditionalCheckFailedException' });
        rows.set(Item.id.S, structuredClone(Item));
      },
    }, 'devices');
  },
  'Azure Table': () => {
    const rows = new Map();
    let n = 0;
    return azureTableStore({
      async getEntity(p) {
        if (!rows.has(p)) throw failure({ statusCode: 404 });
        return structuredClone(rows.get(p));
      },
      async createEntity(e) {
        if (rows.has(e.partitionKey)) throw failure({ statusCode: 409 });
        rows.set(e.partitionKey, { ...e, etag: `W/"${++n}"` });
      },
      async updateEntity(e, mode, { etag }) {
        assert.equal(mode, 'Replace');
        if (rows.get(e.partitionKey)?.etag !== etag) throw failure({ statusCode: 412 });
        rows.set(e.partitionKey, { ...e, etag: `W/"${++n}"` });
      },
    });
  },
  Firestore: () => {
    const rows = new Map();
    let n = 0;
    let writes = 0;
    // Firestore does this if several clients write one document at the same time.
    const busy = () => {
      if (++writes % 2) throw failure({ code: 10 });
    };
    return firestoreStore({
      doc: (id) => ({
        get: async () => ({ exists: rows.has(id), updateTime: rows.get(id)?.time, data: () => rows.get(id).data }),
        async create(data) {
          busy();
          if (rows.has(id)) throw failure({ code: 6 });
          rows.set(id, { data, time: ++n });
        },
        async update(data, { lastUpdateTime }) {
          busy();
          if (rows.get(id)?.time !== lastUpdateTime) throw failure({ code: 9 });
          rows.set(id, { data, time: ++n });
        },
      }),
    });
  },
};

for (const [name, make] of Object.entries(stores)) {
  test(`${name}: one request at three instances runs one time`, async () => {
    const runs = [];
    const apps = cluster(make(), async (r, n) => {
      runs.push([text(r.payload), n, r.id]);
      await sleep(20);
      return `done ${text(r.payload)}`;
    });
    const door = device();
    for (let i = 0; i < 6; i++) {
      const r = door.make('lock', `open ${i}`);
      const replies = await Promise.all([0, 1, 2, 0].map((n) => apps[n].handle(r.bytes)));
      // Later, for example after a new address.
      replies.push(await apps[i % 3].handle(r.bytes));
      for (const reply of replies) assert.deepEqual(reply, replies[0]);
      const m = door.read(r, replies[0]);
      assert.deepEqual([m.code, text(m.payload)], ['2.04', `done open ${i}`]);
    }
    assert.deepEqual(runs.map(([p]) => p), [0, 1, 2, 3, 4, 5].map((i) => `open ${i}`));
    assert.equal(new Set(runs.map(([, , id]) => id)).size, 6);
  });

  test(`${name}: many requests at the same time get different numbers`, async () => {
    const apps = cluster(make(), (r) => text(r.payload));
    const door = device();
    const requests = Array.from({ length: 12 }, (_, i) => door.make('lock', `${i}`));
    const replies = await Promise.all(requests.map((r, i) => apps[i % 3].handle(r.bytes)));
    const numbers = replies.map((b) => Buffer.from(decode(b).options.find(([n]) => n === 9)[1]).toString('hex'));
    assert.equal(new Set(numbers).size, 12, `${numbers}`);
    requests.forEach((r, i) => assert.equal(text(door.read(r, replies[i]).payload), `${i}`));
  });
}

test('a store that does not check the version breaks the rule, so the tests above can fail', async () => {
  const rows = new Map();
  const bad = {
    async load(key) {
      const row = rows.get(key);
      await sleep(10);
      return row;
    },
    save: async (key, data, version = 0) => Boolean(rows.set(key, { data, version: version + 1 })),
  };
  let runs = 0;
  const apps = cluster(bad, async () => void (runs++, await sleep(5)));
  const r = device().make('lock');
  await Promise.all(apps.map((a) => a.handle(r.bytes)));
  assert.ok(runs > 1);
});

test('an instance that stops in the handler: the command does not run again', async () => {
  const store = memoryStore();
  let runs = 0;
  const [first] = cluster(store, () => (runs++, new Promise(() => {})));
  const [, second] = cluster(store, () => void runs++, { waitMs: 60 });
  const r = device().make('lock');
  first.handle(r.bytes);
  await sleep(10);
  const m = decode(await second.handle(r.bytes));
  assert.deepEqual([m.code, text(m.payload), runs], ['5.03', 'the result is not known', 1]);
});

test('removed devices, unknown devices, plain requests and changed bytes', async () => {
  const store = memoryStore();
  let runs = 0;
  const apps = cluster(store, () => void runs++);
  const code = async (app, bytes) => decode(await app.handle(bytes)).code;
  assert.equal(await code(apps[0], encode({ code: '0.02', options: [[11, Buffer.from('lock')]] })), '4.01');
  assert.equal(await code(apps[0], device('other').make('lock').bytes), '4.01');
  const door = device();
  const changed = door.make('lock').bytes.slice();
  changed[changed.length - 1] ^= 1;
  assert.equal(await code(apps[0], changed), '4.00');
  assert.equal(await code(apps[0], device('door', SECRET.map((b) => b ^ 1)).make('lock').bytes), '4.00');
  assert.equal(runs, 0);

  const r = door.make('me', none, '0.01');
  assert.equal(text(door.read(r, await apps[1].handle(r.bytes)).payload), 'front-door');
  // The instances still know the keys.
  await apps[0].revoke(Buffer.from('door'));
  for (const a of apps) assert.equal(await code(a, door.make('lock').bytes), '4.01');
  assert.equal(await code(apps[2], r.bytes), '4.01', 'stored answers are gone too');
  assert.equal(runs, 0);
});

test('a request that waits while its device is removed does not run', async () => {
  const inner = memoryStore();
  let pause;
  const slow = { ...inner, save: async (...a) => (pause && (await pause), inner.save(...a)) };
  let runs = 0;
  const [late] = cluster(slow, () => void runs++);
  const [admin] = cluster(inner, () => {});
  let go;
  pause = new Promise((done) => (go = done));
  const answer = late.handle(device().make('lock').bytes);
  await sleep(5);
  await admin.revoke(Buffer.from('door'));
  go();
  assert.equal(decode(await answer).code, '4.01');
  assert.equal(runs, 0);
});

test('the adapter for Azure never writes without an ETag', async () => {
  const store = azureTableStore({ updateEntity: () => assert.fail('no check') });
  for (const version of ['*', '', null, 1]) await assert.rejects(store.save('k', '{}', version), /ETag/);
});

test('a failure of the store never runs the handler', async () => {
  let runs = 0;
  const fail = async () => { throw new Error('store is down'); };
  for (const store of [{ load: fail, save: fail }, { load: async () => undefined, save: fail }]) {
    const [app] = cluster(store, () => void runs++);
    await assert.rejects(app.handle(device().make('lock').bytes), /down/);
  }
  assert.equal(runs, 0);
});

// The libraries of the clouds repeat a write if its reply is lost. The second one then reports a
// conflict with the first one, which is their own.
const lost = {
  'reports a conflict': () => false,
  'throws': () => {
    throw new Error('connection lost');
  },
};
for (const [name, reply] of Object.entries(lost)) {
  for (const busy of [false, true]) {
    test(`a write that succeeds but ${name} does not lose the command (${busy ? 'another' : 'no'} write follows)`, async () => {
      const inner = memoryStore();
      let writes = 0;
      const store = {
        load: (k) => inner.load(k),
        async save(k, data, version) {
          const ok = await inner.save(k, data, version);
          if (++writes > 1) return ok;
          assert.equal(ok, true);
          if (busy) {
            const { data: d, version: v } = await inner.load(k);
            const record = JSON.parse(d);
            record.requests.push({ id: 'another' });
            assert.equal(await inner.save(k, JSON.stringify(record), v), true);
          }
          return reply();
        },
      };
      let runs = 0;
      const [app, second] = cluster(store, () => `run ${++runs}`, { waitMs: 100 });
      const door = device();
      const r = door.make('lock');
      const m = door.read(r, await app.handle(r.bytes));
      assert.deepEqual([m.code, text(m.payload), runs], ['2.04', 'run 1', 1]);
      assert.equal(text(door.read(r, await second.handle(r.bytes)).payload), 'run 1');
      assert.equal(runs, 1);
    });
  }
}

test('a store that fails before it writes runs nothing', async () => {
  const inner = memoryStore();
  let runs = 0;
  const broken = { load: (k) => inner.load(k), save: async () => { throw new Error('no connection'); } };
  const [app] = cluster(broken, () => `${++runs}`);
  const door = device();
  const reply = await app.handle(door.make('lock').bytes).catch(() => undefined);
  assert.notEqual(reply && decode(reply).code, '2.04');
  assert.equal(runs, 0);
});
