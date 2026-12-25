// Encrypted requests to worker-devices.mjs in the Workers runtime. The device changes its address
// and its flow, and repeats commands. Arguments: UDP port, JSON with the names and keys of two
// devices, and optionally a host name for a Worker in the cloud. The keys must be new: the server refuses the numbers of an earlier run.
import assert from 'node:assert/strict';
import { createSocket } from 'node:dgram';
import { decode, encode } from '../../bindings/typescript/dist/index.js';
import { OscoreKeys } from '../../bindings/typescript/wasm/init.node.js';

const port = Number(process.argv[2]);
const host = process.argv[4] ?? '127.0.0.1';
const secrets = JSON.parse(process.argv[3]);
const [DOOR, LAMP] = Object.keys(secrets);
const none = new Uint8Array();
const open = new Set();

const key = (message) => Buffer.from(message.token).toString('hex');

/** One socket is one address, so one flow. */
function address() {
  const socket = createSocket('udp4');
  open.add(socket);
  const waiting = new Map();
  socket.on('message', (b) => {
    const m = decode(b);
    // A slow server first sends an empty acknowledgement, and the answer later with its own message ID (RFC 7252
    // section 5.2.2). So the token finds the request, not the message ID.
    if (m.code === '0.00') return;
    if (m.type === 'CON') socket.send(encode({ type: 'ACK', code: '0.00', messageId: m.messageId }), port, host);
    waiting.get(key(m))?.(b);
  });
  return {
    async send(bytes, wait = 20_000) {
      const reply = new Promise((done) => waiting.set(key(decode(bytes)), done));
      const end = Date.now() + wait;
      while (Date.now() < end) {
        socket.send(bytes, port, host);
        const r = await Promise.race([reply, new Promise((done) => setTimeout(done, 1500))]);
        if (r) return r;
      }
      throw new Error('no answer');
    },
  };
}

function device(name, secret = secrets[name]) {
  const keys = new OscoreKeys(Buffer.from(secret, 'hex'), none, Buffer.from(name), Uint8Array.of(0x53), undefined);
  let id = Math.floor(Math.random() * 30000);
  const make = (path, payload = '', code = '0.02') =>
    keys.request(encode({ code, messageId: ++id, token: Uint8Array.of(id >> 8, id), options: [[11, Buffer.from(path)]], payload: Buffer.from(payload) }));
  const read = (r, reply) => {
    const m = decode(keys.response(r.binding, reply));
    return `${m.code} ${Buffer.from(m.payload)}`;
  };
  return { make, read };
}

const door = device(DOOR);
const lamp = device(LAMP);
let at = address();

let r = door.make('me', '', '0.01');
assert.equal(door.read(r, await at.send(r.bytes)), `2.05 ${DOOR}`);
console.log('ok  the object knows its device');

// The same bytes from three addresses: each flow is a different run of the Worker.
r = door.make('echo', 'open');
const first = await at.send(r.bytes);
const payload = (b) => Buffer.from(decode(b).payload).toString('hex');
for (const other of [address(), address()]) assert.equal(payload(await other.send(r.bytes)), payload(first));
assert.equal(door.read(r, first), '2.04 open');
console.log('ok  a repeated command at a new address gets the stored answer');

for (let i = 0; i < 5; i++) {
  at = address();
  r = door.make('echo', `${i}`);
  assert.equal(door.read(r, await at.send(r.bytes)), `2.04 ${i}`);
}
console.log('ok  a new address for each command');

const many = Array.from({ length: 24 }, (_, i) => {
  const d = i % 2 ? door : lamp;
  return [d, d.make('echo', `n${i}`), i];
});
const both = [address(), address()];
await Promise.all(many.map(async ([d, q, i]) => assert.equal(d.read(q, await both[i % 2].send(q.bytes)), `2.04 n${i}`)));
console.log('ok  24 commands of two devices at the same time');

await new Promise((done) => setTimeout(done, 3000));
r = door.make('echo', 'awake');
assert.equal(door.read(r, await at.send(r.bytes)), '2.04 awake');
console.log('ok  the flow ended while the device slept');

const code = async (bytes) => decode(await at.send(bytes)).code;
assert.equal(await code(device('ghost', '00'.repeat(16)).make('echo').bytes), '4.01');
// An old number is refused before the decryption, so the attacker uses a new one.
const attacker = device(DOOR, '00'.repeat(16));
for (let i = 0; i < 99; i++) attacker.make('echo');
assert.equal(await code(attacker.make('echo').bytes), '4.00');
assert.equal(await code(encode({ code: '0.01', messageId: 9, options: [[11, Buffer.from('temperature')]] })), '4.01');
console.log('ok  unknown devices, wrong keys and plain requests are refused');
for (const s of open) s.close();
