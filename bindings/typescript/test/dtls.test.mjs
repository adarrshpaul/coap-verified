// CoAP over DTLS with real UDP sockets on this computer. Needs `openssl` for the certificates.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createSocket } from 'node:dgram';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, test } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';
import { connect } from '../dist/client.js';
import { serveDtls } from '../dist/dtls.js';
import * as core from '#wasm';
import { CoapApp, SecureApp, decode, encode, memoryStore } from '../dist/index.js';
import { RenewApp } from '../dist/renew.js';

const KEY = new Uint8Array(16).fill(7);
const LARGE = Uint8Array.from({ length: 20_000 }, (_, i) => (i * 7) % 251);
const folder = mkdtempSync(join(tmpdir(), 'coap-dtls-'));
after(() => rmSync(folder, { recursive: true }));

const file = (name) => join(folder, name);
const pem = (name) => ({ chain: readFileSync(file(`${name}.pem`), 'utf8'), key: readFileSync(file(`${name}.key`), 'utf8') });
const openssl = (...args) => execFileSync('openssl', args, { stdio: 'pipe' });
const EC = ['-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes'];

function authority(name) {
  openssl('req', '-x509', ...EC, '-days', '2', '-subj', `/CN=${name}`, '-addext', 'keyUsage=critical,keyCertSign',
    '-keyout', file(`${name}.key`), '-out', file(`${name}.pem`));
  return pem(name).chain;
}

function certificate(name, ca, usage) {
  openssl('req', ...EC, '-subj', `/CN=${name}`, '-keyout', file(`${name}.key`), '-out', file(`${name}.csr`));
  const names = usage === 'serverAuth' ? 'subjectAltName=IP:127.0.0.1,DNS:coap.example\n' : '';
  writeFileSync(file('ext'), `${names}extendedKeyUsage=${usage}\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nauthorityKeyIdentifier=keyid\n`);
  openssl('x509', '-req', '-days', '2', '-in', file(`${name}.csr`), '-CA', file(`${ca}.pem`), '-CAkey', file(`${ca}.key`),
    '-CAcreateserial', '-extfile', file('ext'), '-out', file(`${name}.pem`));
  return pem(name);
}

const ca = authority('root');
const other = authority('other');
const own = certificate('server', 'root', 'serverAuth');
const device = certificate('lamp-9', 'root', 'clientAuth');
const stranger = certificate('stranger', 'other', 'clientAuth');

/** Closes everything at the end of the test, also if it fails. */
function closer(t) {
  const all = [];
  t.after(() => all.reverse().forEach((c) => c.close()));
  return (c) => (all.push(c), c);
}

function lamp() {
  const app = new CoapApp();
  const state = { value: 'off', body: new Uint8Array() };
  app.get('/lamp', () => state.value, { obs: true });
  app.get('/who', (r) => r.identity ?? 'nobody');
  app.get('/large', () => LARGE);
  app.put('/large', (r) => void (state.body = r.payload));
  return { app, state };
}

const text = (r) => Buffer.from(r.payload).toString();
const failure = (reason) => (e) => e.reason === reason;

/** Between the two sides. After `move`, the server sees a new address of the client. */
async function router(port) {
  const inside = createSocket('udp4');
  let client;
  let outside;
  const bind = (s, p = 0) => new Promise((done) => s.bind(p, '127.0.0.1', done));
  const move = async () => {
    const s = createSocket('udp4');
    s.on('message', (m) => inside.send(m, client.port, client.address));
    await bind(s);
    outside?.close();
    outside = s;
  };
  await move();
  inside.on('message', (m, from) => {
    client = from;
    outside.send(m, port, '127.0.0.1');
  });
  await bind(inside);
  return { port: inside.address().port, move, close: () => (inside.close(), outside.close()) };
}

test('a shared key: requests, large bodies, the identity and observation', async (t) => {
  const use = closer(t);
  const { app, state } = lamp();
  const server = use(await serveDtls(app, { port: 0, devices: { 'lamp-7': KEY } }));
  const client = use(await connect(`coaps://127.0.0.1:${server.port}`, { dtls: { identity: 'lamp-7', key: KEY } }));
  assert.equal(text(await client.get('/who')), 'lamp-7');
  assert.deepEqual((await client.get('/large')).payload, LARGE);
  assert.equal((await client.put('/large', LARGE)).code, '2.04');
  assert.deepEqual(state.body, LARGE);
  const values = client.observe('/lamp');
  assert.equal(text((await values.next()).value.response), 'off');
  state.value = 'on';
  await server.notify('/lamp');
  assert.equal(text((await values.next()).value.response), 'on');
  await values.return();
});

test('an error in onConnect does not stop the server', async (t) => {
  const log = t.mock.method(console, 'error', () => {});
  const use = closer(t);
  const onConnect = async () => {
    throw new Error('no place for the log');
  };
  const server = use(await serveDtls(lamp().app, { port: 0, devices: { 'lamp-7': KEY }, onConnect }));
  const client = use(await connect(`coaps://127.0.0.1:${server.port}`, { dtls: { identity: 'lamp-7', key: KEY } }));
  assert.equal(text(await client.get('/who')), 'lamp-7');
  assert.equal(log.mock.callCount(), 1);
});

test('certificates: both sides know the other one', async (t) => {
  const use = closer(t);
  const server = use(await serveDtls(lamp().app, { port: 0, certificate: own, clientCa: ca, devices: { 'lamp-7': KEY } }));
  const uri = `coaps://127.0.0.1:${server.port}`;
  const client = use(await connect(uri, { dtls: { ca, certificate: device } }));
  assert.equal(text(await client.get('/who')), 'lamp-9');
  const named = use(await connect(uri, { dtls: { ca, certificate: device, server: 'coap.example' } }));
  assert.equal(text(await named.get('/who')), 'lamp-9');
  const withKey = use(await connect(uri, { dtls: { identity: 'lamp-7', key: KEY } }));
  assert.equal(text(await withKey.get('/who')), 'lamp-7');

  // Wrong servers.
  for (const dtls of [{ ca: other, certificate: device }, { ca, certificate: device, server: 'example.com' }]) {
    const refuses = use(await connect(uri, { dtls }));
    await assert.rejects(refuses.get('/who'), (e) => e.reason === 'handshake' && /ertificate/.test(e.cause.message));
  }
  // Wrong devices.
  for (const dtls of [{ ca }, { ca, certificate: stranger }]) {
    const refused = use(await connect(uri, { dtls }));
    const answer = await Promise.race([refused.get('/who').catch(() => 'refused'), sleep(1500, 'silence')]);
    assert.ok(answer === 'refused' || answer === 'silence', String(answer));
  }
});

test('a server without clientCa does not know who a client is', async (t) => {
  const use = closer(t);
  const server = use(await serveDtls(lamp().app, { port: 0, certificate: own }));
  const client = use(await connect(`coaps://127.0.0.1:${server.port}`, { dtls: { ca } }));
  assert.equal(text(await client.get('/who')), 'nobody');
});

test('a session and an observation continue after a new address', async (t) => {
  const use = closer(t);
  const { app, state } = lamp();
  const server = use(await serveDtls(app, { port: 0, devices: { 'lamp-7': KEY }, certificate: own }));
  const uri = async () => {
    const path = use(await router(server.port));
    return [path, `coaps://127.0.0.1:${path.port}`];
  };
  for (const dtls of [{ identity: 'lamp-7', key: KEY }, { ca }]) {
    state.value = 'off';
    const [path, address] = await uri();
    const client = use(await connect(address, { dtls }));
    const values = client.observe('/lamp');
    assert.equal(text((await values.next()).value.response), 'off');
    await path.move();
    // A new session would lose the observation. The device also proves its address with Echo here.
    assert.deepEqual((await client.get('/large')).payload, LARGE);
    state.value = 'on';
    await server.notify('/lamp');
    assert.equal(text((await values.next()).value.response), 'on');
    await values.return();
  }
});

test('a device can be added, changed and removed', async (t) => {
  const use = closer(t);
  const server = use(await serveDtls(lamp().app, { port: 0 }));
  const uri = `coaps://127.0.0.1:${server.port}`;
  server.addDevice('lamp-7', KEY);
  const client = use(await connect(uri, { dtls: { identity: 'lamp-7', key: KEY } }));
  assert.equal(text(await client.get('/who')), 'lamp-7');
  // The same key changes nothing.
  server.addDevice('lamp-7', KEY);
  assert.equal(text(await client.get('/who')), 'lamp-7');
  server.addDevice('lamp-7', new Uint8Array(16).fill(8));
  const old = await Promise.race([client.get('/who').then(text, () => 'refused'), sleep(1500, 'silence')]);
  assert.notEqual(old, 'lamp-7');
  const next = use(await connect(uri, { dtls: { identity: 'lamp-7', key: new Uint8Array(16).fill(8) } }));
  assert.equal(text(await next.get('/who')), 'lamp-7');
  server.removeDevice('lamp-7');
  const gone = await Promise.race([next.get('/who').then(text, () => 'refused'), sleep(1500, 'silence')]);
  assert.notEqual(gone, 'lamp-7');
});

test('the client makes a new session after the server closed the old one', async (t) => {
  const use = closer(t);
  const first = use(await serveDtls(lamp().app, { port: 0, devices: { 'lamp-7': KEY } }));
  const { port } = first;
  const client = use(await connect(`coaps://127.0.0.1:${port}`, { dtls: { identity: 'lamp-7', key: KEY } }));
  assert.equal(text(await client.get('/who')), 'lamp-7');
  first.close();
  await sleep(100);
  use(await serveDtls(lamp().app, { port, devices: { 'lamp-7': KEY } }));
  assert.equal(text(await client.get('/who')), 'lamp-7');
});

test('wrong settings are refused at once', async () => {
  const uri = 'coaps://127.0.0.1:5';
  await assert.rejects(connect(uri), TypeError);
  await assert.rejects(connect('coap://127.0.0.1:5', { dtls: { identity: 'a', key: KEY } }), TypeError);
  await assert.rejects(connect(uri, { dtls: { identity: 'a', key: new Uint8Array(15) } }), /16 bytes/);
  await assert.rejects(connect(uri, { dtls: { ca: 'no certificate' } }), /certificate/);
  await assert.rejects(connect(uri, { dtls: { ca, certificate: { chain: own.chain, key: device.key } } }), /does not belong/);
  await assert.rejects(connect(uri, { dtls: { ca, certifcate: own } }), /unknown name/);
  const { app } = lamp();
  await assert.rejects(serveDtls(app, { port: 0, devices: { a: new Uint8Array(15) } }), /16 bytes/);
  await assert.rejects(serveDtls(app, { port: 0, clientCa: ca }), /own certificate/);
});

test('a client that you close ends its requests', async (t) => {
  const use = closer(t);
  const silent = use(createSocket('udp4'));
  await new Promise((done) => silent.bind(0, '127.0.0.1', done));
  const client = await connect(`coaps://127.0.0.1:${silent.address().port}`, { dtls: { identity: 'a', key: KEY } });
  const request = client.get('/who');
  setTimeout(() => client.close(), 50);
  await assert.rejects(request, failure('closed'));
});

test('encrypted apps: an observation continues after a new address', async (t) => {
  const use = closer(t);
  const secret = new Uint8Array(16).fill(1);
  const keys = () => ({ name: 'c1', masterSecret: secret });
  for (const make of [(app) => new RenewApp(app, { keys }), (app) => new SecureApp(app, { keys, store: memoryStore() })]) {
    const { app, state } = lamp();
    const served = make(app);
    const server = use(await serveDtls(served, { port: 0, devices: { 'lamp-7': KEY } }));
    const path = use(await router(server.port));
    let number = 0;
    const numbers = served instanceof RenewApp ? 'renew' : { load: () => number, save: (n) => void (number = n) };
    const client = use(await connect(`coaps://127.0.0.1:${path.port}`, {
      dtls: { identity: 'lamp-7', key: KEY },
      keys: { masterSecret: secret, clientId: Uint8Array.of(1), numbers },
    }));
    const values = client.observe('/lamp');
    assert.equal(text((await values.next()).value.response), 'off');
    await path.move();
    await client.get('/lamp');
    state.value = 'on';
    await server.notify('/lamp');
    const next = (await Promise.race([values.next(), sleep(3000)]))?.value;
    assert.equal(next && text(next.response), 'on', served.constructor.name);
    await values.return();
  }
});

// The name of the device is in the peer, so that all its sessions share one part of the memory.
test('one stolen key cannot stop the uploads of other devices', () => {
  let endpoint;
  const upload = (peer, id, path, num, more) => {
    const block = [27, Uint8Array.of(num << 4 | (more ? 8 : 0) | 6)];
    const bytes = encode({ code: '0.02', messageId: id, options: [[11, new TextEncoder().encode(path)], block], payload: new Uint8Array(1024) });
    const { kind, bytes: reply } = endpoint.receive(peer, bytes, 0);
    return kind === 'reply' ? decode(reply).code : kind;
  };
  for (const thief of [(i) => `${i} lamp-7`, (i) => `${i} 192.0.2.7`]) {
    endpoint = new core.UdpEndpoint(new Uint8Array(16), new Uint16Array(), 1 << 20, false);
    for (let i = 0; i < 1000; i++) upload(thief(i), 1, 'x', 0, true);
    for (const peer of ['1 lamp-8', '1 192.0.2.8']) {
      assert.equal(upload(peer, 1, 'x', 0, true), '2.31');
      for (let i = 0; i < 300; i++) upload(thief(2000 + i), 1, 'x', 0, true);
      assert.equal(upload(peer, 2, 'x', 1, false), 'request');
    }
  }
});
