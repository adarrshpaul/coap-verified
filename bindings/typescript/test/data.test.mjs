import assert from 'node:assert/strict';
import { test } from 'node:test';
import { CoapApp, decode, encode } from '../dist/index.js';
import * as cbor from '../dist/cbor.js';
import * as dns from '../dist/dns.js';
import * as multipart from '../dist/multipart.js';
import * as problem from '../dist/problem.js';
import * as senml from '../dist/senml.js';
import { Tokens } from '../dist/stateless.js';

const hex = (s) => Uint8Array.from(Buffer.from(s, 'hex'));

test('CBOR: the examples of RFC 8949 Appendix A', () => {
  const same = [
    ['00', 0], ['1903e8', 1000], ['1b000000e8d4a51000', 1000000000000], ['3903e7', -1000],
    ['1bffffffffffffffff', 18446744073709551615n], ['3bffffffffffffffff', -18446744073709551616n],
    ['fb3ff199999999999a', 1.1], ['f4', false], ['f6', null], ['f7', undefined],
    ['4401020304', hex('01020304')], ['6449455446', 'IETF'], ['8301820203820405', [1, [2, 3], [4, 5]]],
  ];
  for (const [bytes, value] of same) {
    assert.deepEqual(cbor.decode(hex(bytes)), value, bytes);
    assert.deepEqual(cbor.encode(value), hex(bytes), bytes);
  }
  const time = cbor.decode(hex('c11a514b67b0'));
  assert.deepEqual([cbor.tagOf(time), time.value], [1, 1363896240]);
  assert.deepEqual(cbor.encode(cbor.tag(1, 1363896240)), hex('c11a514b67b0'));
  assert.deepEqual(cbor.decode(hex('a201020304')), new Map([[1, 2], [3, 4]]));
  assert.deepEqual({ ...cbor.decode(hex('a26161016162820203')) }, { a: 1, b: [2, 3] });
});

test('CBOR: bad content and bad values', () => {
  // The last two: 1 and 1.0 are two keys in CBOR and one in JavaScript, and a simple value without a meaning.
  for (const bad of ['', '18', 'a201020103', '0000', '81'.repeat(100) + '00', 'a20101f93c0002', 'f863']) {
    assert.throws(() => cbor.decode(hex(bad)), { name: 'ContentError', code: '4.00' }, bad);
  }
  const loop = [];
  loop.push(loop);
  for (const bad of [loop, new Date(), () => 1, Symbol('x'), 2n ** 64n]) {
    assert.throws(() => cbor.encode(bad), TypeError);
  }
  // `__proto__` is a normal key and changes no object.
  const odd = cbor.decode(cbor.encode(JSON.parse('{"__proto__": {"admin": true}}')));
  assert.equal(odd.admin, undefined);
  assert.equal({}.admin, undefined);
});

test('SenML in JSON and CBOR', () => {
  const records = [
    { name: 'dev1/t', unit: 'Cel', value: 21.5, time: 1800000000 },
    { name: 'dev1/on', value: true },
    { name: 'dev1/raw', value: hex('0102'), updateTime: 60 },
  ];
  for (const format of [110, 112]) assert.deepEqual(senml.parse(senml.write(records, format), format), records);
  const pack = Buffer.from('[{"bn":"d/","bt":1800000000,"bu":"Cel","n":"a","v":1},{"n":"b","v":2,"t":5}]');
  assert.deepEqual(senml.parse(pack, 110), [
    { name: 'd/a', unit: 'Cel', value: 1, time: 1800000000 },
    { name: 'd/b', unit: 'Cel', value: 2, time: 1800000005 },
  ]);
  const wanted = senml.writeFetch([{ name: 'dev1/on' }], 322);
  assert.deepEqual(senml.fetch(records, wanted, 322), [records[1]]);
  const changes = senml.writePatch([{ name: 'dev1/on', value: false }, { remove: { name: 'dev1/raw' } }], 320);
  assert.deepEqual(senml.patch(records, changes, 320), [records[0], { name: 'dev1/on', value: false }]);
  assert.throws(() => senml.write([{ name: 'x', vaule: 1 }], 110), /vaule/);
});

test('a multipart body and a problem', () => {
  const parts = [[0, Buffer.from('on')], [60, null]];
  const back = multipart.parse(multipart.write(parts));
  assert.deepEqual(back, [[0, Uint8Array.from(parts[0][1])], [60, null]]);

  const p = {
    title: 'no such lamp',
    detail: { text: 'nicht da', language: 'de' },
    responseCode: '4.04',
    unprocessedOptions: [9],
    more: [['my-key', 'x']],
  };
  assert.deepEqual(problem.parse(problem.write(p)), p);
  const r = problem.response('4.04', { title: 'no such lamp' });
  assert.equal(r.code, '4.04');
  assert.deepEqual(problem.parse(r.payload), { title: 'no such lamp' });
  assert.throws(() => problem.write({}), /at least one/);
});

test('bad content in a handler gives the code for the client, and not 5.00', async () => {
  const app = new CoapApp();
  app.route('PATCH', '/t', (r) => senml.write(senml.patch([], r.payload, r.contentFormat), 110));
  const ask = async (format, payload) => {
    const options = [[11, Buffer.from('t')], [12, Uint8Array.of(format >> 8, format & 255)]];
    return decode(await app.handle(encode({ code: '0.06', options, payload: Buffer.from(payload) }))).code;
  };
  assert.equal(await ask(320, '['), '4.00');
  assert.equal(await ask(50, '[]'), '4.15');
  assert.equal(await ask(320, '[{"n":"a","v":1}]'), '2.04');
});

test('DNS over CoAP: the handler, also without an answer from the DNS server', async () => {
  const query = dns.query('example.org');
  assert.deepEqual(query, hex('00000100000100000000000007 6578616d706c65 036f7267 00001c0001'.replaceAll(' ', '')));
  const asked = [];
  let fail = false;
  const app = new CoapApp();
  app.route('FETCH', '/', dns.handler(async (q) => {
    asked.push(q);
    if (fail) throw new Error('test: the DNS server is off');
    const record = hex('c00c001c00010000012c0010000102030405060708090a0b0c0d0e0f');
    const answer = Uint8Array.from([...q, ...record]);
    answer.set([0x81, 0x80], 2);
    answer[7] = 1;
    return answer;
  }));
  const options = [[12, Uint8Array.of(2, 41)], [17, Uint8Array.of(2, 41)]];
  const send = async (payload) => decode(await app.handle(encode({ code: '0.05', options, payload })));
  const r = await send(query);
  assert.equal(r.code, '2.05');
  assert.deepEqual(r.options.find(([n]) => n === 14)[1], Uint8Array.of(1, 44), 'Max-Age 300');
  assert.deepEqual(asked, [query]);
  fail = true;
  const failed = await send(query);
  assert.equal(failed.payload[3] & 15, 2, 'SERVFAIL');
  assert.equal((await send(query.slice(0, 9))).code, '4.00');
});

test('state in a token', () => {
  const tokens = new Tokens(new Uint8Array(16).fill(7), 60);
  const [server, other, state] = ['a', 'b', 'client 5'].map((s) => Uint8Array.from(Buffer.from(s)));
  const token = tokens.seal(server, state, 100);
  assert.deepEqual(tokens.open(server, token, 150), state);
  assert.equal(tokens.open(other, token, 150), undefined);
  assert.equal(tokens.open(server, token, 1000), undefined);
  tokens.free();
});
