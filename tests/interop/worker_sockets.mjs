// Push to a quiet device over a WebSocket, in the Workers runtime with a real Durable Object.
// Arguments: TCP port or https://... of a Worker in the cloud, device name, its key, the token.
import assert from 'node:assert/strict';
import { setTimeout as sleep } from 'node:timers/promises';
import { wsDevice } from '../../bindings/typescript/test/ws-device.mjs';

const [port, name, key, token] = process.argv.slice(2);
const http = port.startsWith('https://') ? port.replace(/\/$/, '') : `http://127.0.0.1:${port}`;
const sockets = http.replace('http', 'ws');
const device = wsDevice(name, Buffer.from(key, 'hex'));
const kid = Buffer.from(name).toString('hex');

async function connect(query = `?kid=${kid}`) {
  const ws = new WebSocket(`${sockets}/.well-known/coap${query}`, 'coap');
  ws.binaryType = 'arraybuffer';
  const got = [];
  const waiting = [];
  ws.onmessage = (e) => (waiting.length ? waiting.shift()(Buffer.from(e.data)) : got.push(Buffer.from(e.data)));
  await new Promise((done, fail) => ((ws.onopen = done), (ws.onerror = () => fail(new Error('refused')))));
  const next = () =>
    Promise.race([
      got.length ? Promise.resolve(got.shift()) : new Promise((done) => waiting.push(done)),
      sleep(10_000, undefined, { ref: false }).then(() => assert.fail('nothing arrived')),
    ]);
  assert.deepEqual([...(await next())], [0, 0xe1]);
  return { ws, next, got };
}

async function setTarget(value, authorization = `Bearer ${token}`) {
  const r = await fetch(`${http}/devices/${name}/target`, { method: 'PUT', body: value, headers: { authorization } });
  return r.ok ? (await r.json()).notified : r.status;
}

const { ws, next, got } = await connect();
const r = device.observe('target');
ws.send(r.bytes);
assert.equal(device.read(r, await next()).code, '2.05');
console.log('ok  the device observes /target');

assert.equal(await setTarget('21'), 1);
assert.equal(device.read(r, await next()).text, '21');
console.log('ok  a change arrives without a question');

// The runtime puts an object to sleep after about 10 seconds.
await sleep(12_000);
assert.equal(await setTarget('22'), 1);
assert.equal(device.read(r, await next()).text, '22');
console.log('ok  a change arrives after 12 quiet seconds');

const values = ['a', 'b', 'c', 'd', 'e', 'f'];
await Promise.all(values.map((v) => setTarget(v)));
const texts = [];
for (const _ of values) texts.push(device.read(r, await next()).text);
assert.equal(texts.length, 6);
console.log('ok  six changes at the same time');

const q = device.get('me');
ws.send(q.bytes);
assert.equal(device.read(q, await next()).text, name);
ws.send(wsDevice('other', new Uint8Array(16)).get('me').bytes);
await new Promise((done) => (ws.onclose = done));
assert.equal(got.length, 0);
console.log('ok  a message of a different device ends the connection');

let left = 1;
for (let i = 0; i < 50 && left; i++) {
  left = await setTarget('nobody listens');
  if (left) await sleep(100);
}
assert.equal(left, 0);
console.log('ok  the object forgets a closed connection');

const again = await connect();
const o = device.observe('target');
again.ws.send(o.bytes);
assert.equal(device.read(o, await again.next()).text, 'nobody listens');
again.ws.close();
console.log('ok  a new connection reads the state that it missed');

await assert.rejects(connect('?kid=00ff'));
await assert.rejects(connect(''));
assert.equal(await setTarget('x', 'Bearer wrong'), 401);
console.log('ok  unknown devices and wrong tokens are refused');
