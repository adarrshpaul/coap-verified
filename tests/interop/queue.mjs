// 40 devices send at the same time. The queue joins the messages, and none is lost.
import assert from 'node:assert/strict';
import { setTimeout as sleep } from 'node:timers/promises';
import { decode, encode } from '../../bindings/typescript/dist/index.js';

const url = `http://127.0.0.1:${process.argv[2]}/`;
const names = Array.from({ length: 40 }, (_, i) => `m${i}`);
await Promise.all(
  names.map(async (name, i) => {
    const body = encode({ code: '0.02', messageId: i, options: [[11, Buffer.from('telemetry')]], payload: Buffer.from(name) });
    const r = await fetch(url, { method: 'POST', body });
    assert.equal(decode(new Uint8Array(await r.arrayBuffer())).code, '2.04');
  }),
);
let batches = [];
for (let i = 0; i < 100 && batches.flat().length < 40; i++) {
  await sleep(100);
  batches = await (await fetch(url)).json();
}
assert.deepEqual(batches.flat().sort(), names.sort());
assert.ok(batches.length < 10, `${batches.length} batches`);
console.log(`ok  40 measurements arrived in ${batches.length} batches`);
