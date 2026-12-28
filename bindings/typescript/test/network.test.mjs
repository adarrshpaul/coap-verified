// Real UDP sockets on this computer.
import assert from 'node:assert/strict';
import { createSocket } from 'node:dgram';
import dnsPromises from 'node:dns/promises';
import { syncBuiltinESMExports } from 'node:module';
import { test } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';
import * as ace from '../dist/ace.js';
import { connect } from '../dist/client.js';
import { Registration, ResourceDirectory } from '../dist/directory.js';
import * as dns from '../dist/dns.js';
import { CoapApp, CoapResponse, SecureApp, memoryStore } from '../dist/index.js';
import { serveProxy } from '../dist/proxy.js';
import { RenewApp } from '../dist/renew.js';
import { SealedApp } from '../dist/sealed.js';
import { serveUdp } from '../dist/udp.js';

const LARGE = Uint8Array.from({ length: 20_000 }, (_, i) => (i * 7) % 251);
const secret = (n = 1) => new Uint8Array(16).fill(n);
const bytes = (s) => Uint8Array.from(Buffer.from(s));

/** Closes everything at the end of the test, also if it fails. */
function closer(t) {
  const all = [];
  t.after(() => all.reverse().forEach((c) => c.close()));
  return (c) => (all.push(c), c);
}

function lamp() {
  const app = new CoapApp();
  const state = { value: 'off', calls: 0, body: new Uint8Array() };
  app.get('/lamp', () => (state.calls++, state.value), { obs: true, rt: 'light' });
  app.put('/lamp', (r) => void (state.value = r.text()));
  app.get('/who', (r) => r.identity ?? 'nobody');
  app.get('/large', () => LARGE);
  app.route('FETCH', '/same', (r) => r.payload);
  app.put('/large', (r) => void (state.body = r.payload));
  app.get('/args', (r) => ({ ...r.query }));
  return { app, state };
}

async function next(values, want, ms = 5000) {
  const end = AbortSignal.timeout(ms);
  for (;;) {
    const r = await Promise.race([values.next(), new Promise((_, no) => end.addEventListener('abort', () => no(new Error(`no ${want}`))))]);
    if (r.done || r.value.response.text?.() === want || Buffer.from(r.value.response.payload).toString() === want) return r;
  }
}

test('the client: requests, large bodies, errors and observation', async (t) => {
  const use = closer(t);
  const { app, state } = lamp();
  const server = use(await serveUdp(app, { port: 0 }));
  const client = use(await connect(`coap://127.0.0.1:${server.port}`));
  assert.equal(Buffer.from((await client.get('/lamp')).payload).toString(), 'off');
  assert.equal((await client.get('/none')).code, '4.04');
  assert.deepEqual((await client.get('/large')).payload, LARGE);
  assert.equal((await client.put('/large', LARGE)).code, '2.04');
  assert.deepEqual((await client.request('FETCH', '/same', { payload: LARGE })).payload, LARGE);
  assert.deepEqual(state.body, LARGE);
  assert.equal(Buffer.from((await client.get('/args?a=%C3%A4&b')).payload).toString(), '{"a":"ä","b":""}');
  const many = await Promise.all(Array.from({ length: 50 }, () => client.get('/lamp')));
  assert.ok(many.every((r) => r.code === '2.05'));

  const values = client.observe('/lamp');
  await next(values, 'off');
  state.value = 'on';
  await server.notify('/lamp');
  await next(values, 'on');
  await values.return();
  await assert.rejects(client.get('no-slash'), TypeError);
  await assert.rejects(connect('coaps://127.0.0.1'), TypeError);
  await assert.rejects(client.get('/lamp', { signal: AbortSignal.abort() }), { name: 'AbortError' });
  const open = client.get('/lamp');
  client.close();
  await assert.rejects(open, { reason: 'closed' });
});

test('a datagram from another address is not an answer', async (t) => {
  const use = closer(t);
  const quiet = use(createSocket('udp4'));
  await new Promise((done) => quiet.bind(0, '127.0.0.1', done));
  const other = use(createSocket('udp4'));
  const client = use(await connect(`coap://127.0.0.1:${quiet.address().port}`));
  const answered = client.get('/x', { signal: AbortSignal.timeout(400) });
  const [request, from] = await new Promise((done) => quiet.once('message', (b, f) => done([b, f])));
  const reply = Buffer.concat([Buffer.from([0x60 | (request[0] & 15), 0x45]), request.subarray(2, 4 + (request[0] & 15))]);
  other.send(reply, from.port, from.address);
  await assert.rejects(answered, { name: 'TimeoutError' });
});

test('SecureApp and a client that keeps its numbers', async (t) => {
  const use = closer(t);
  const { app } = lamp();
  const keys = (kid) => (Buffer.from(kid).toString() === 'c1' ? { name: 'client-1', masterSecret: secret() } : undefined);
  const server = use(await serveUdp(new SecureApp(app, { keys, store: memoryStore() }), { port: 0 }));
  const uri = `coap://127.0.0.1:${server.port}`;
  let kept = 0;
  const saves = [];
  const numbers = { load: () => kept, save: (n) => void saves.push((kept = n)) };
  const mine = { masterSecret: secret(), clientId: bytes('c1'), numbers };
  const first = use(await connect(uri, { keys: mine }));
  assert.equal(Buffer.from((await first.get('/who')).payload).toString(), 'client-1');
  await Promise.all(Array.from({ length: 5 }, () => first.get('/lamp')));
  assert.deepEqual(saves, [100]);
  // The program starts again: it must not use a number two times.
  const second = use(await connect(uri, { keys: mine }));
  assert.equal((await second.get('/who')).code, '2.05');
  assert.deepEqual(saves, [100, 200]);

  const wrong = use(await connect(uri, { keys: { ...mine, masterSecret: secret(2), numbers: { load: () => 500, save() {} } } }));
  await assert.rejects(wrong.get('/who'), { reason: 'unprotected' });
  const plain = use(await connect(uri));
  assert.equal((await plain.get('/who')).code, '4.01');
});

/** Each app that encrypts by itself, and a client for it. */
async function encrypted(use, app) {
  const keys = (kid) => ({ name: Buffer.from(kid).toString(), masterSecret: secret() });
  const apps = [
    [new SecureApp(app, { keys, store: memoryStore() }), () => { let n = 0; return { load: () => n, save: (v) => void (n = v) }; }],
    [new RenewApp(app, { keys }), () => 'renew'],
  ];
  const all = [];
  for (const [secure, numbers] of apps) {
    const server = use(await serveUdp(secure, { port: 0 }));
    const client = async (id) =>
      use(await connect(`coap://127.0.0.1:${server.port}`, { keys: { masterSecret: secret(), clientId: bytes(id), numbers: numbers() } }));
    all.push({ name: secure.constructor.name, server, client });
  }
  return all;
}

// Around each limit: one block inside, one block outside, a kept answer, and many blocks.
const SIZES = [0, 1, 511, 512, 513, 900, 1000, 1023, 1024, 1025, 1100, 7900, 8100, LARGE.length];

test('encrypted bodies of each size, in both directions, and each command runs one time', async (t) => {
  let runs = 0;
  const app = new CoapApp();
  const answer = (r) => (runs++, LARGE.slice(0, Number(r.query.n)));
  const methods = ['GET', 'POST', 'PUT', 'DELETE', 'FETCH', 'PATCH', 'IPATCH'];
  for (const method of methods) app.route(method, '/down', answer);
  app.route('FETCH', '/up', (r) => r.payload);
  app.put('/up', (r) => (runs++, r.payload));
  for (const { name, client } of await encrypted(closer(t), app)) {
    const c = await client('c1');
    for (const n of SIZES) {
      for (const method of methods) {
        runs = 0;
        const r = await c.request(method, `/down?n=${n}`, { signal: AbortSignal.timeout(5000) });
        assert.deepEqual(r.payload, LARGE.slice(0, n), `${name} ${method} ${n}`);
        if (method !== 'GET') assert.equal(runs, 1, `${name} ${method} ${n}`);
      }
      const same = await c.request('FETCH', '/up', { payload: LARGE.slice(0, n), signal: AbortSignal.timeout(5000) });
      assert.deepEqual(same.payload, LARGE.slice(0, n), `${name} FETCH ${n}`);
      runs = 0;
      const r = await c.put('/up', LARGE.slice(0, n), { signal: AbortSignal.timeout(5000) });
      assert.deepEqual([r.payload, runs], [LARGE.slice(0, n), 1], `${name} upload ${n}`);
    }
  }
});

test('many encrypted commands at the same time, from a new client', async (t) => {
  let runs = 0;
  const app = new CoapApp().post('/cmd/:i', (r) => (runs++, r.params.i.padEnd(1500, '.')));
  for (const { name, client } of await encrypted(closer(t), app)) {
    runs = 0;
    const c = await client('c1');
    const all = await Promise.all(Array.from({ length: 8 }, (_, i) => c.post(`/cmd/${i}`)));
    assert.deepEqual(all.map((r) => r.text()), Array.from({ length: 8 }, (_, i) => `${i}`.padEnd(1500, '.')), name);
    assert.equal(runs, 8, name);
  }
});

test('observation through each app that encrypts', async (t) => {
  const { app, state } = lamp();
  for (const { client, server } of await encrypted(closer(t), app)) {
    state.value = 'off';
    const values = (await client('c1')).observe('/lamp');
    await next(values, 'off');
    for (const v of ['on', 'dim']) {
      state.value = v;
      await server.notify('/lamp');
      assert.equal((await next(values, v)).done, false);
    }
    await values.return();
  }
});

test('four devices in one: large answers at the same time do not push each other out', async (t) => {
  let runs = 0;
  const app = new CoapApp().post('/r/:i/:n', (r) => (runs++, r.params.i.padEnd(Number(r.params.n), '.')));
  for (const { name, client } of await encrypted(closer(t), app)) {
    runs = 0;
    const c = await client('c1');
    const worker = async (w) => {
      for (let i = 0; i < 12; i++) {
        const n = [1500, 10, 7900][i % 3];
        assert.equal((await c.post(`/r/${w}-${i}/${n}`)).text(), `${w}-${i}`.padEnd(n, '.'), name);
      }
    };
    await Promise.all([0, 1, 2, 3].map(worker));
    assert.equal(runs, 48, name);
  }
});

test('many observations of one path do not end the one of another path', async (t) => {
  const use = closer(t);
  let state = 'old';
  const app = new CoapApp().get('/busy', () => state, { obs: true }).get('/quiet', () => 'x', { obs: true });
  const keys = () => ({ name: 'c1', masterSecret: secret() });
  const server = use(await serveUdp(new SecureApp(app, { keys, store: memoryStore() }), { port: 0 }));
  let n = 0;
  const numbers = { load: () => n, save: (v) => void (n = v) };
  const client = use(await connect(`coap://127.0.0.1:${server.port}`, { keys: { masterSecret: secret(), clientId: bytes('c1'), numbers } }));
  const busy = client.observe('/busy');
  await next(busy, 'old');
  for (let i = 0; i < 10; i++) await next(client.observe('/quiet'), 'x');
  state = 'new';
  await server.notify('/busy');
  await next(busy, 'new');
});

test('observations that end do not fill the store', async (t) => {
  const use = closer(t);
  const store = memoryStore();
  let record = '';
  const seen = { ...store, save: (k, data, v) => ((record = data), store.save(k, data, v)) };
  let state = '0';
  const app = new CoapApp().get('/t', () => state, { obs: true });
  const server = use(await serveUdp(new SecureApp(app, { keys: () => ({ name: 'c1', masterSecret: secret() }), store: seen }), { port: 0 }));
  let n = 0;
  const numbers = { load: () => n, save: (v) => void (n = v) };
  const client = use(await connect(`coap://127.0.0.1:${server.port}`, { keys: { masterSecret: secret(), clientId: bytes('c1'), numbers } }));
  for (let i = 0; i < 3; i++) {
    const old = client.observe('/t');
    await next(old, '0');
    await old.return();
  }
  const values = client.observe('/t');
  await next(values, '0');
  state = 'new';
  await server.notify('/t');
  await next(values, 'new');
  // The first request of a new address stays: the server refused it, to see a proof of the address.
  assert.equal(JSON.parse(record).observers.length, 2);
  await values.return();
  await sleep(200);
  assert.equal(JSON.parse(record).observers.length, 1);
});

test('a state that is stale at once does not make the client ask all the time', async (t) => {
  const use = closer(t);
  const keys = () => ({ name: 'c1', masterSecret: secret() });
  let n = 0;
  const own = { keys: { masterSecret: secret(), clientId: bytes('c1'), numbers: { load: () => n, save: (v) => void (n = v) } } };
  for (const [wrap, options] of [[(app) => app, {}], [(app) => new SecureApp(app, { keys, store: memoryStore() }), own]]) {
    let runs = 0;
    const served = wrap(new CoapApp().get('/t', () => (runs++, new CoapResponse('x', { options: [[14, new Uint8Array()]] })), { obs: true }));
    const server = use(await serveUdp(served, { port: 0 }));
    const values = use(await connect(`coap://127.0.0.1:${server.port}`, options)).observe('/t');
    await next(values, 'x');
    assert.equal((await values.next()).value.stale, true);
    const more = values.next();
    await sleep(300);
    assert.ok(runs <= 2, `${runs} runs`);
    await server.notify('/t');
    assert.equal((await more).value.response.text(), 'x');
    await values.return();
  }
});

test('a state that is good for months does not keep the client and the proxy busy', async (t) => {
  const use = closer(t);
  const app = new CoapApp();
  const months = new Uint8Array(4).fill(255);
  app.get('/serial', () => new CoapResponse('7', { options: [[14, months]] }), { obs: true });
  const server = use(await serveUdp(app, { port: 0 }));
  const proxy = use(await serveProxy({ port: 0, allowInternal: true }));
  // Node warns each time a timer is too long, and then runs it at once.
  const warnings = [];
  const note = (warning) => warnings.push(warning.name);
  process.on('warning', note);
  t.after(() => process.off('warning', note));
  const direct = use(await connect(`coap://127.0.0.1:${server.port}`));
  await next(direct.observe('/serial'), '7');
  await sleep(50);
  assert.equal(warnings.length, 0, 'the client');
  direct.close();
  const through = use(await connect(`coap://127.0.0.1:${proxy.port}`, { proxy: true }));
  await next(through.observe(`coap://127.0.0.1:${server.port}/serial`), '7');
  through.close();
  await sleep(50);
  assert.equal(warnings.length, 0, 'the proxy');
});

test('an encrypted observation goes on after the server starts again', async (t) => {
  t.mock.method(Math, 'random', () => -0.49); // waits 0.1 s and not 5 to 15 s
  const use = closer(t);
  const keys = () => ({ name: 'c1', masterSecret: secret() });
  const store = memoryStore();
  let state = 'before';
  const app = () => new CoapApp().get('/t', () => new CoapResponse(state, { options: [[14, Uint8Array.of(1)]] }), { obs: true });
  let n = 0;
  const cases = [
    [() => new SecureApp(app(), { keys, store }), { load: () => n, save: (v) => void (n = v) }],
    [() => new RenewApp(app(), { keys }), 'renew'],
  ];
  for (const [make, numbers] of cases) {
    state = 'before';
    const old = await serveUdp(make(), { port: 0 });
    const client = use(await connect(`coap://127.0.0.1:${old.port}`, { keys: { masterSecret: secret(), clientId: bytes('c1'), numbers } }));
    const values = client.observe('/t');
    await next(values, 'before');
    old.close();
    await sleep(100);
    state = 'after';
    const server = use(await serveUdp(make(), { port: old.port }));
    assert.equal((await values.next()).value.stale, true);
    await next(values, 'after');
    state = 'later';
    await server.notify('/t');
    await next(values, 'later');
    await values.return();
  }
});

test('an observation goes on after the server starts again', async (t) => {
  t.mock.method(Math, 'random', () => -0.49); // waits 0.1 s and not 5 to 15 s
  const use = closer(t);
  let state = 'before';
  const make = () => new CoapApp().get('/t', () => new CoapResponse(state, { options: [[14, Uint8Array.of(1)]] }), { obs: true });
  const old = await serveUdp(make(), { port: 0 });
  const values = use(await connect(`coap://127.0.0.1:${old.port}`)).observe('/t');
  await next(values, 'before');
  old.close();
  await sleep(100);
  state = 'after';
  const server = use(await serveUdp(make(), { port: old.port }));
  assert.equal((await values.next()).value.stale, true);
  await next(values, 'after');
  state = 'later';
  await server.notify('/t');
  await next(values, 'later');
  await values.return();
});

test('each algorithm works, and both sides must have the same one', async (t) => {
  const use = closer(t);
  const { app } = lamp();
  let device = { name: 'client-1', masterSecret: secret() };
  const keys = (kid) => (kid[0] === 1 ? device : undefined);
  const secure = use(await serveUdp(new SecureApp(app, { keys, store: memoryStore() }), { port: 0 }));
  const renew = use(await serveUdp(new RenewApp(app, { keys }), { port: 0 }));
  const own = { masterSecret: secret(), clientId: Uint8Array.of(1) };
  let number = 0;
  const store = { load: () => number, save: (n) => void (number = n) };
  const names = ['AES-CCM-16-64-128', 'AES-CCM-16-64-256', 'AES-CCM-16-128-128', 'AES-CCM-16-128-256', 'A128GCM', 'A256GCM', 'ChaCha20/Poly1305'];
  for (const [i, algorithm] of names.entries()) {
    device = { ...device, algorithm };
    for (const [server, numbers] of [[secure, store], [renew, 'renew']]) {
      const uri = `coap://127.0.0.1:${server.port}`;
      const client = use(await connect(uri, { keys: { ...own, numbers, algorithm } }));
      assert.equal(Buffer.from((await client.get('/who')).payload).toString(), 'client-1', algorithm);
      const wrong = use(await connect(uri, { keys: { ...own, numbers, algorithm: names[(i + 1) % 7] } }));
      await assert.rejects(wrong.get('/who'), (e) => ['unprotected', 'rejected'].includes(e.reason), algorithm);
    }
  }
  await assert.rejects(connect('coap://127.0.0.1:5', { keys: { ...own, numbers: 'renew', algorithm: 'AES' } }), /unknown algorithm/);
});

test('RenewApp: both sides can start again, and a device can lose its keys', async (t) => {
  const use = closer(t);
  const { app, state } = lamp();
  let device = { name: 'client-1', masterSecret: secret() };
  const make = () => new RenewApp(app, { keys: (kid) => (kid[0] === 1 ? device : undefined) });
  let renew = make();
  let server = await serveUdp(renew, { port: 0 });
  const { port } = server;
  const keys = { masterSecret: secret(), clientId: Uint8Array.of(1), numbers: 'renew' };
  const client = use(await connect(`coap://127.0.0.1:${port}`, { keys }));
  assert.equal(Buffer.from((await client.get('/who')).payload).toString(), 'client-1');
  const again = use(await connect(`coap://127.0.0.1:${port}`, { keys }));
  assert.equal((await again.get('/who')).code, '2.05');
  server.close();
  renew = make();
  server = await serveUdp(renew, { port });
  t.after(() => server.close());
  assert.equal((await client.get('/who')).code, '2.05', 'the server started again');
  assert.equal((await client.put('/large', LARGE)).code, '2.04');
  assert.deepEqual(state.body, LARGE);
  assert.deepEqual((await client.get('/large')).payload, LARGE);

  const values = client.observe('/lamp');
  await next(values, 'off');
  state.value = 'on';
  await server.notify('/lamp');
  await next(values, 'on');
  device = undefined;
  await renew.forget(Uint8Array.of(1));
  await assert.rejects(next(values, 'x'), { reason: 'unprotected' });
  await assert.rejects(client.get('/who'), { reason: 'unprotected' });
});

test('access tokens: login, rights, new rights, end of a token', async (t) => {
  const use = closer(t);
  const { app, state } = lamp();
  const deviceKey = secret(9);
  const tokens = new ace.TokenApp(app, { key: deviceKey, audience: 'lamp-7', public: { '/who': ['GET'] }, tokenAddress: 'coaps://as.example/token' });
  const server = use(await serveUdp(tokens, { port: 0 }));
  const uri = `coap://127.0.0.1:${server.port}`;
  const now = Math.floor(Date.now() / 1000);
  const claims = (more) => ({ audience: 'lamp-7', expires: now + 60, rights: { '/lamp': ['GET'] }, ...more });
  const key = { id: bytes('k1'), secret: secret(3) };
  const token = ace.issueToken(deviceKey, claims({ key }));
  assert.deepEqual(ace.readToken(deviceKey, token), claims({ key }));
  assert.throws(() => ace.readToken(secret(8), token), /not a valid token/);

  const client = use(await connect(uri));
  assert.equal((await client.get('/lamp')).code, '4.01');
  await client.login(ace.grantToken({ token, seconds: 60, key }).payload);
  assert.equal(Buffer.from((await client.get('/lamp')).payload).toString(), 'off');
  assert.match(Buffer.from((await client.get('/who')).payload).toString(), /^login-\d+$/);
  assert.equal((await client.put('/lamp', 'on')).code, '4.05');
  assert.equal((await client.get('/large')).code, '4.03');
  await client.update(ace.issueToken(deviceKey, claims({ known: key.id, rights: { '/lamp': ['GET', 'PUT'] } })));
  assert.equal((await client.put('/lamp', 'on')).code, '2.04');

  const values = client.observe('/lamp');
  await next(values, 'on');
  state.value = 'dim';
  await server.notify('/lamp');
  await next(values, 'dim');

  const other = use(await connect(uri));
  const short = { id: bytes('k2'), secret: secret(4) };
  const last = ace.issueToken(deviceKey, claims({ key: short, expires: now + 2 }));
  await other.login(ace.grantToken({ token: last, key: short }).payload);
  const ends = other.observe('/lamp');
  await next(ends, 'dim');
  await assert.rejects(next(ends, 'x'), { reason: 'unprotected' }, 'the end of the token ends the observation');
  // The first login goes on.
  assert.equal((await client.get('/lamp')).code, '2.05');

  const revoked = ace.readRevoked(ace.writeRevoked([ace.tokenHash(token)]));
  await tokens.revoke(revoked);
  assert.equal((await client.get('/lamp').catch((e) => e.response)).code, '2.05', 'the login has a newer token');
  for (const bad of [claims({ key, audience: 'door' }), claims({ key, expires: now - 1 })]) {
    const c = use(await connect(uri));
    const grant = ace.grantToken({ token: ace.issueToken(deviceKey, bad), key }).payload;
    await assert.rejects(c.login(grant), { reason: 'rejected' });
  }
});

test('messages between a client and its authorization server', () => {
  const request = { audience: 'lamp-7', rights: { '/lamp': ['GET', 'PUT'], '/door': ['GET'] } };
  const read = ace.readTokenRequest(ace.writeTokenRequest(request));
  assert.equal(read.audience, 'lamp-7');
  assert.deepEqual(ace.commonRights(read.rights, { '/lamp': ['GET'], '/x': ['GET'] }), { '/lamp': ['GET'] });
  assert.equal(ace.refuseToken('invalid_scope').code, '4.00');
  assert.throws(() => ace.readTokenRequest(bytes('x')), { code: '4.00' });
});

test('the directory: registration, observed lookup, end, and two owners', async (t) => {
  const use = closer(t);
  const directory = new ResourceDirectory({ fresh: false });
  const server = use(await serveUdp(directory, { port: 0 }));
  const uri = `coap://127.0.0.1:${server.port}`;
  const [device, viewer] = [use(await connect(uri)), use(await connect(uri))];
  const links = viewer.observe('/rd-lookup/res?rt=light');
  assert.equal((await links.next()).value.response.payload.length, 0);
  const entry = use(new Registration(device, 'lamp1', '</light>;rt="light"', { lifetime: 60, parameters: ['base=coap://192.0.2.1'] }));
  await entry.ready();
  assert.equal(directory.size, 1);
  const seen = await links.next();
  assert.match(Buffer.from(seen.value.response.payload).toString(), /<coap:\/\/192\.0\.2\.1\/light>;rt="?light/);
  entry.setLinks('</light>;rt="heat"');
  for (let r = seen; Buffer.from(r.value.response.payload).length; r = await links.next());
  const core = await viewer.get('/.well-known/core');
  assert.match(Buffer.from(core.payload).toString(), /core\.rd/);
  assert.equal((await viewer.post('/.well-known/rd?ep=x')).code, '4.04', 'closed by default');
  const short = await device.post('/rd?ep=short&lt=3600&base=coap://192.0.2.2', '</s>;rt="light"', { contentFormat: 40 });
  assert.equal(short.code, '2.01');
  assert.ok((await links.next()).value.response.payload.length > 0);
  // This changes no link, but its new end counts.
  const place = short.options.filter(([n]) => n === 8).map(([, v]) => Buffer.from(v).toString()).join('/');
  assert.equal((await device.post(`/${place}?lt=1`)).code, '2.04');
  assert.equal((await links.next()).value.response.payload.length, 0, 'the end of a registration reaches the observer');
});

test('the directory behind keys: another device cannot take a name', async (t) => {
  const use = closer(t);
  const directory = new ResourceDirectory();
  const keys = (kid) => ({ name: `device-${kid[0]}`, masterSecret: secret(kid[0]) });
  const server = use(await serveUdp(new RenewApp(directory, { keys }), { port: 0 }));
  const make = async (n) =>
    use(await connect(`coap://127.0.0.1:${server.port}`, { keys: { masterSecret: secret(n), clientId: Uint8Array.of(n), numbers: 'renew' } }));
  const [one, two] = [await make(1), await make(2)];
  const lookup = two.observe('/rd-lookup/ep');
  await lookup.next();
  await use(new Registration(one, 'lamp1', '</a>', { parameters: ['base=coap://192.0.2.1'] })).ready();
  assert.match(Buffer.from((await lookup.next()).value.response.payload).toString(), /lamp1/, 'an encrypted notification');
  const taken = await two.post('/rd?ep=lamp1&base=coap://192.0.2.9', '</b>', { contentFormat: 40 });
  assert.match(taken.code, /^4\./);
});

test('the simple registration', async (t) => {
  const use = closer(t);
  const directory = new ResourceDirectory({ fresh: false, simple: true });
  const server = use(await serveUdp(directory, { port: 0 }));
  const { app } = lamp();
  // A device has one socket for both roles, so here the request goes out by hand.
  const socket = use(createSocket('udp4'));
  await new Promise((done) => socket.bind(0, '127.0.0.1', done));
  const { encode, decode } = await import('../dist/index.js');
  const done = new Promise((resolve) => {
    socket.on('message', async (b, from) => {
      const m = decode(b);
      if (m.code.startsWith('0.') && m.code !== '0.00') socket.send(await app.handle(b), from.port, from.address);
      else if (m.code !== '0.00') resolve(m);
    });
  });
  const options = [[11, bytes('.well-known')], [11, bytes('rd')], [15, bytes('ep=simple')]];
  socket.send(encode({ code: '0.02', messageId: 1, token: bytes('t'), options }), server.port, '127.0.0.1');
  assert.equal((await done).code, '2.04');
  const viewer = use(await connect(`coap://127.0.0.1:${server.port}`));
  const found = Buffer.from((await viewer.get('/rd-lookup/res?ep=simple&rt=light')).payload).toString();
  assert.match(found, new RegExp(`coap://127.0.0.1:${socket.address().port}/lamp`));
});

test('the proxy: cache, large bodies, shared observation, closed networks', async (t) => {
  const use = closer(t);
  const { app, state } = lamp();
  const server = use(await serveUdp(app, { port: 0 }));
  const origin = `coap://127.0.0.1:${server.port}`;
  const open = use(await serveProxy({ port: 0, allowInternal: true, permit: (_, address, port) => address === '127.0.0.1' && port === server.port }));
  const strict = use(await serveProxy({ port: 0 }));
  const [a, b, c] = await Promise.all([open, open, strict].map((p) => connect(`coap://127.0.0.1:${p.port}`, { proxy: true })));
  [a, b, c].forEach(use);
  assert.equal((await a.get(`${origin}/lamp`)).code, '2.05');
  assert.equal((await b.get(`${origin}/lamp`)).code, '2.05');
  assert.equal(state.calls, 1, 'the second answer is from the cache');
  assert.deepEqual((await a.get(`${origin}/large`)).payload, LARGE);
  assert.equal((await a.put(`${origin}/large`, LARGE)).code, '2.04');
  assert.deepEqual(state.body, LARGE);
  assert.equal((await a.put(`${origin}/lamp`, 'on')).code, '2.04');
  const values = [a.observe(`${origin}/lamp`), b.observe(`${origin}/lamp`)];
  await Promise.all(values.map((v) => next(v, 'on')));
  state.value = 'dim';
  await server.notify('/lamp');
  await Promise.all(values.map((v) => next(v, 'dim')));
  assert.equal((await c.get(`${origin}/lamp`)).code, '4.03');
  assert.equal((await c.get('coap://localhost/x')).code, '4.03', 'also by name');
  assert.equal((await a.get('coap://127.0.0.1:9/x')).code, '4.03', 'permit says no');
  assert.equal((await a.get('/x')).code, '4.04');
  assert.equal((await a.get('http://127.0.0.1/x')).code, '5.05');
  await assert.rejects(serveProxy({ host: '0.0.0.0', port: 0 }), /insecure/);
});

test('the proxy: slow names of one client do not take all threads', async (t) => {
  const use = closer(t);
  const { app } = lamp();
  const server = use(await serveUdp(app, { port: 0 }));
  const names = [];
  let running = 0;
  let most = 0;
  const real = dnsPromises.lookup;
  t.after(() => {
    dnsPromises.lookup = real;
    syncBuiltinESMExports();
  });
  dnsPromises.lookup = async (name) => {
    names.push(name);
    most = Math.max(most, ++running);
    await new Promise((done) => setTimeout(done, 200));
    running--;
    if (name === 'gone.example') throw new Error('unknown');
    return [{ address: '127.0.0.1', family: 4 }];
  };
  syncBuiltinESMExports();
  const proxy = use(await serveProxy({ host: '::', port: 0, insecure: true, verifyAddresses: false, allowInternal: true, timeoutMs: 700 }));
  // One client sends one request at a time, so these are twelve clients with one address.
  const get = async (host, to = '127.0.0.1') => use(await connect(`coap://${to}:${proxy.port}`, { proxy: true })).get(`coap://${host}:${server.port}/lamp`);
  const slow = Promise.all(Array.from({ length: 12 }, (_, i) => get(`slow${i}.example`)));
  await new Promise((done) => setTimeout(done, 50));
  assert.equal((await get('127.0.0.1')).code, '2.05', 'an address needs no lookup');
  assert.equal(most, 2);
  assert.equal((await get('other.example', '[::1]')).code, '2.05');
  const codes = (await slow).map((r) => r.code);
  assert.equal(most, 3, 'a different client does not wait');
  assert.ok(codes.includes('2.05') && codes.includes('5.04'), `the last ones waited too long: ${codes}`);
  assert.ok(names.length < 12, 'and need no lookup after that');

  names.length = 0;
  assert.deepEqual((await Promise.all([get('same.example'), get('same.example')])).map((r) => r.code), ['2.05', '2.05']);
  assert.equal((await get('same.example')).code, '2.05');
  assert.deepEqual(names, ['same.example'], 'one lookup for all');
  for (let i = 0; i < 2; i++) assert.equal((await get('gone.example')).code, '5.02');
  assert.equal(names.length, 3, 'a failure is not stored');
});

test('a reverse proxy', async (t) => {
  const use = closer(t);
  const { app } = lamp();
  const server = use(await serveUdp(app, { port: 0 }));
  const reverse = (r) => (r.segments[0] === 'lamp' ? `coap://127.0.0.1:${server.port}` : undefined);
  const proxy = use(await serveProxy({ port: 0, reverse }));
  const client = use(await connect(`coap://127.0.0.1:${proxy.port}`));
  assert.equal(Buffer.from((await client.get('/lamp')).payload).toString(), 'off');
  assert.equal((await client.get('/who')).code, '4.04');
});

test('DNS over CoAP to a DNS server over UDP that also gets false answers', async (t) => {
  const use = closer(t);
  const upstream = use(createSocket('udp4'));
  const ids = new Set();
  await new Promise((done) => upstream.bind(0, '127.0.0.1', done));
  upstream.on('message', (q, from) => {
    ids.add(q.readUInt16BE(0));
    const answer = Buffer.concat([q, Buffer.from('c00c001c00010000012c0010000102030405060708090a0b0c0d0e0f', 'hex')]);
    answer.set([0x81, 0x80], 2);
    answer[7] = 1;
    const wrong = Buffer.from(answer);
    wrong[0] ^= 1;
    wrong[wrong.length - 1] = 0xff;
    upstream.send(wrong, from.port, from.address);
    upstream.send(answer, from.port, from.address);
  });
  const app = new CoapApp();
  app.route('FETCH', '/', dns.handler(dns.udpResolver('127.0.0.1', upstream.address().port, 1000)));
  const server = use(await serveUdp(app, { port: 0 }));
  const client = use(await connect(`coap://127.0.0.1:${server.port}`));
  const [one, two] = [await dns.ask(client, dns.query('example.org')), await dns.ask(client, dns.query('example.net'))];
  assert.equal(one.at(-1), 15);
  assert.equal(two.at(-1), 15);
  assert.equal(ids.size, 2, 'a new random ID each time');
});

test('an error of the network does not stop the client', async (t) => {
  const use = closer(t);
  const socket = createSocket('udp4');
  await new Promise((done) => socket.bind(0, '127.0.0.1', done));
  const { port } = socket.address();
  socket.close();
  await sleep(20);
  const client = use(await connect(`coap://127.0.0.1:${port}`));
  const answer = client.get('/lamp');
  await sleep(300);
  use(await serveUdp(lamp().app, { port }));
  assert.equal((await answer).code, '2.05', 'the repetition arrives');
});

test('an encrypted server forgets observations that ended', async (t) => {
  t.mock.timers.enable({ apis: ['Date'] });
  let open = 0;
  class Fake extends SealedApp {
    async open(request) {
      open++;
      return { request, client: 'c1', seal: (r) => r, forget: () => void open-- };
    }
  }
  const app = new Fake(new CoapApp().get('/s', () => 's', { obs: true }));
  // The server ended each observation at once, and nobody calls notify.
  app.attach({ observers: () => [], send() {} });
  for (let i = 0; i < 1000; i++) {
    t.mock.timers.tick(1000);
    const raw = { method: 1, path: ['s'], query: [], options: [[6, bytes('')]], payload: bytes(''), token: Uint8Array.of(i >> 8, i) };
    await app.dispatch(raw, undefined, true, undefined, { address: 'a', port: 1 });
  }
  assert.ok(open < 80, `${open}`);
});

test('a message to each observer does not search through all', async () => {
  class Fake extends SealedApp {
    async open(request) {
      return { request, client: 'c1', seal: (r) => r, forget() {} };
    }
  }
  const [all, hosts] = [[], []];
  let [looks, sent] = [0, 0];
  class Inside extends CoapApp {
    attach(host) {
      hosts.push(host);
      return super.attach(host);
    }
  }
  const app = new Fake(new Inside().get('/s', () => 's', { obs: true }));
  app.attach({ observers: () => (looks++, all), send: () => void sent++ });
  for (let port = 0; port < 50; port++) {
    const raw = { method: 1, path: ['s'], query: [], options: [[6, bytes('')]], payload: bytes(''), token: Uint8Array.of(1) };
    const from = { address: 'a', port };
    await app.dispatch(raw, undefined, true, undefined, from);
    all.push({ raw, from });
  }
  for (const to of hosts[0].observers()) hosts[0].send(to, new CoapResponse('new'));
  assert.deepEqual([sent, looks], [50, 1]);
});

for (const kind of ['plain', 'renew', 'secure']) {
  test(`slow handlers: the newest state arrives last, ${kind}`, async (t) => {
    const use = closer(t);
    const [state, waits, seen] = [{ value: 'old' }, [], []];
    const inside = new CoapApp().get('/t', async () => {
      const { value } = state;
      await sleep(waits.shift() ?? 0);
      return value;
    }, { obs: true });
    const keys = () => ({ name: 'c1', masterSecret: secret() });
    const app = { plain: () => inside, renew: () => new RenewApp(inside, { keys }), secure: () => new SecureApp(inside, { keys, store: memoryStore() }) }[kind]();
    let number = 0;
    const numbers = kind === 'renew' ? 'renew' : { load: () => number, save: (n) => void (number = n) };
    const options = kind === 'plain' ? {} : { keys: { masterSecret: secret(), clientId: bytes('c1'), numbers } };
    const server = use(await serveUdp(app, { port: 0, verifyAddresses: false }));
    const client = use(await connect(`coap://127.0.0.1:${server.port}`, options));
    await client.get('/t');
    const until = async (want) => {
      for (let i = 0; i < 200 && seen.at(-1) !== want; i++) await sleep(20);
      await sleep(100);
      assert.equal(seen.at(-1), want, seen.join());
    };
    // A change while the first answer is on its way.
    waits.push(200);
    const values = client.observe('/t');
    (async () => {
      for await (const { response } of values) seen.push(Buffer.from(response.payload).toString());
    })().catch(() => {});
    await sleep(100);
    state.value = 'new';
    await server.notify('/t');
    await until('new');
    // Two changes, and the handler for the first one is slower.
    waits.push(300);
    state.value = '1';
    const first = server.notify('/t');
    await sleep(50);
    state.value = '2';
    await server.notify('/t');
    await first;
    await until('2');
  });
}

test('an error of one observer does not stop the notifications of the others', async (t) => {
  const use = closer(t);
  let [state, slow, finished] = ['old', 0, 0];
  const handler = async () => {
    const value = state;
    await sleep(slow);
    finished++;
    return value;
  };
  const app = new CoapApp().get('/t', handler, { obs: true });
  const [store, broken] = [memoryStore(), new Set()];
  let last;
  const load = async (key) => {
    if (broken.has(key)) throw new Error('no store');
    last = key;
    return store.load(key);
  };
  const keys = (kid) => ({ name: Buffer.from(kid).toString(), masterSecret: secret() });
  const server = use(await serveUdp(new SecureApp(app, { keys, store: { ...store, load } }), { port: 0, verifyAddresses: false }));
  const all = [];
  for (let i = 0; i < 4; i++) {
    let n = 0;
    const numbers = { load: () => n, save: (v) => void (n = v) };
    const client = use(await connect(`coap://127.0.0.1:${server.port}`, { keys: { masterSecret: secret(), clientId: bytes(`c${i}`), numbers } }));
    const values = client.observe('/t');
    await next(values, 'old');
    if (i === 0) broken.add(last);
    else all.push(values);
  }
  [state, slow, finished] = ['new', 100, 0];
  await assert.rejects(server.notify('/t'), /no store/);
  assert.ok(finished >= all.length, `notify ended after ${finished} of ${all.length}`);
  for (const values of all) await next(values, 'new');
});

test('two observations of one encrypted device get a change at the same time', async (t) => {
  const use = closer(t);
  let [state, n] = ['old', 0];
  const app = new CoapApp().get('/t', () => state, { obs: true });
  const keys = () => ({ name: 'c1', masterSecret: secret() });
  const server = use(await serveUdp(new SecureApp(app, { keys, store: memoryStore() }), { port: 0, verifyAddresses: false }));
  const numbers = { load: () => n, save: (v) => void (n = v) };
  const client = use(await connect(`coap://127.0.0.1:${server.port}`, { keys: { masterSecret: secret(), clientId: bytes('c1'), numbers } }));
  const both = [client.observe('/t'), client.observe('/t')];
  for (const values of both) await next(values, 'old');
  for (const value of ['new', 'newer', 'newest']) {
    state = value;
    await server.notify('/t');
    for (const values of both) await next(values, value);
  }
});

test('an observation that is replaced while its handler runs sends nothing with the old keys', async () => {
  const waits = [];
  const inside = new CoapApp().get('/s', async () => (await waits.pop(), 's'), { obs: true });
  class Fake extends SealedApp {
    async open(request) {
      let over = false;
      const seal = (r) => {
        assert.ok(!over, 'this request is over');
        return r;
      };
      return { request, client: 'c1', seal, forget: () => (over = true) };
    }
  }
  const app = new Fake(inside);
  const raw = { method: 1, path: ['s'], query: [], options: [[6, new Uint8Array()]], payload: new Uint8Array(), token: bytes('t') };
  const from = { address: 'a', port: 1 };
  await app.dispatch(raw, undefined, true, undefined, from);
  let go;
  waits.push(new Promise((done) => (go = done)));
  const late = app.changed({ raw, from }, ['s']);
  await sleep(1);
  assert.equal(waits.length, 0, 'the handler runs');
  await app.dispatch({ ...raw }, undefined, true, undefined, from);
  go();
  assert.equal(await late, undefined);
});

test('a store that fails gives an answer, and the device can go on after that', async (t) => {
  const use = closer(t);
  t.mock.method(console, 'error', () => {});
  const store = memoryStore();
  let down = false;
  const load = async (key) => {
    if (down) throw new Error('no store');
    return store.load(key);
  };
  const keys = () => ({ name: 'c1', masterSecret: secret() });
  const app = new SecureApp(new CoapApp().get('/t', () => 'x'), { keys, store: { ...store, load } });
  const server = use(await serveUdp(app, { port: 0, verifyAddresses: false }));
  let n = 0;
  const numbers = { load: () => n, save: (v) => void (n = v) };
  const client = use(await connect(`coap://127.0.0.1:${server.port}`, { keys: { masterSecret: secret(), clientId: bytes('c1'), numbers } }));
  await client.get('/t');
  down = true;
  // More than one device can have open at the same time.
  for (let i = 0; i < 80; i++) await assert.rejects(client.get('/t'), /unprotected \(5\.00\)/);
  down = false;
  assert.equal((await client.get('/t')).text(), 'x');
});
