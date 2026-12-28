import assert from 'node:assert/strict';
import { test } from 'node:test';
import { CoapApp, decode, encode } from 'coap-verified';
import { Telemetry, eventHubsSink, iotCoreSink, kinesisSink, pubSubSink, queueSink } from 'coap-verified/telemetry';

const record = (i, data = 'AA==') => ({ id: `${i}`, device: `d${i}`, path: '/t', time: 1, format: null, data });
const parse = (b) => JSON.parse(Buffer.from(b).toString());

test('measurements share calls, and each answer waits for the service', async () => {
  const calls = [];
  let go;
  const wait = new Promise((done) => (go = done));
  const t = new Telemetry({ maxRecords: 10, maxBytes: 1e6, send: async (r) => (calls.push(r.length), wait) }, { waitMs: 5 });
  let answered = 0;
  const all = Array.from({ length: 25 }, (_, i) => t.add(record(i)).then((ok) => (answered++, ok)));
  await new Promise((done) => setTimeout(done, 30));
  assert.deepEqual([calls, answered], [[10, 10, 5], 0]);
  go();
  assert.ok((await Promise.all(all)).every(Boolean));
});

test('size limits: of one record, of one call, of the memory', async () => {
  const calls = [];
  const t = new Telemetry({ maxRecords: 100, maxBytes: 1000, send: async (r) => void calls.push(JSON.stringify(r).length) }, { waitMs: 1, maxPending: 3000 });
  assert.equal(await t.add(record(1, 'x'.repeat(1000))), false);
  const results = await Promise.all(Array.from({ length: 10 }, (_, i) => t.add(record(i, 'x'.repeat(400)))));
  assert.ok(calls.every((n) => n <= 1100), `${calls}`);
  const stored = results.filter(Boolean).length;
  assert.ok(stored >= 5 && stored < 10, `${stored}`);
  assert.equal(await t.add(record(1)), true, 'the memory is free again');
});

test('Kinesis stores a part of a call', async () => {
  let input;
  const client = { putRecords: async (i) => ((input = i), { FailedRecordCount: 1, Records: i.Records.map((_, n) => (n === 1 ? { ErrorCode: 'ProvisionedThroughputExceededException' } : { SequenceNumber: '1' })) }) };
  const t = new Telemetry(kinesisSink(client, 's'), { waitMs: 1 });
  assert.deepEqual(await Promise.all([0, 1, 2].map((i) => t.add(record(i)))), [true, false, true]);
  assert.deepEqual([input.StreamName, input.Records[2].PartitionKey, parse(input.Records[2].Data).id], ['s', 'd2', '2']);
});

test('one large measurement does not make the call for all others fail', async () => {
  // As the documentation of AWS describes it: one record has no error of its own for its size.
  const putRecords = async ({ Records }) => {
    if (Records.some((r) => r.Data.length + r.PartitionKey.length > 1024 * 1024)) throw new Error('InvalidArgumentException');
    return { Records: Records.map(() => ({ SequenceNumber: '1' })) };
  };
  const t = new Telemetry(kinesisSink({ putRecords }, 's'), { waitMs: 1 });
  assert.deepEqual(await Promise.all([t.add(record(0)), t.add(record(1, 'A'.repeat(1024 * 1024)))]), [true, false]);
  // The device must not send it again and again.
  const request = { identity: 'd', path: '/t', payload: new Uint8Array(900_000), option: () => undefined };
  assert.equal((await t.handler(request)).code, '4.13');
});

test('one refused Pub/Sub message, a failed Event Hubs call, a queue', async (c) => {
  c.mock.method(console, 'error', () => {});
  const topic = { publishMessage: async ({ data }) => (parse(data).id === '1' ? Promise.reject(new Error('no')) : 'id') };
  let t = new Telemetry(pubSubSink(topic), { waitMs: 1 });
  assert.deepEqual(await Promise.all([0, 1].map((i) => t.add(record(i)))), [true, false]);
  t = new Telemetry(eventHubsSink({ sendBatch: async () => Promise.reject(new Error('no')) }), { waitMs: 1 });
  assert.deepEqual(await Promise.all([0, 1].map((i) => t.add(record(i)))), [false, false]);
  const sent = [];
  t = new Telemetry(queueSink(() => ({ send: async (m) => sent.push(m) }), true));
  assert.equal(await t.add(record(3)), true);
  assert.equal(sent[0][0].id, '3');
});

test('a device cannot select the topic of a different device', async () => {
  const topics = [];
  const t = new Telemetry(iotCoreSink({ publish: async ({ topic }) => topics.push(topic) }, 'coap'));
  await t.add({ ...record(1), device: '../lamp/#', path: '/a%2F/+/b' });
  assert.deepEqual(topics, ['coap/..%2Flamp%2F%23/a%252F/%2B/b']);
});

test('the handler: identity, content format, and 5.03 if nothing was stored', async () => {
  const got = [];
  let ok = true;
  const sink = { maxRecords: 1, maxBytes: 1e5, send: async (r) => (got.push(...r), [ok]) };
  const post = async (t, identity) => {
    const app = new CoapApp({ token: 'a-token' }).post('/t/:room', t.handler);
    const body = encode({ code: '0.02', options: [[11, Buffer.from('t')], [11, Buffer.from('a/b')], [12, Uint8Array.of(50)]], payload: Buffer.from('{"t":1}') });
    const headers = { authorization: 'Bearer a-token', ...(identity ? { 'coap-identity': identity } : {}) };
    return decode(new Uint8Array(await (await app.fetch(new Request('https://f/', { method: 'POST', headers, body }))).arrayBuffer()));
  };
  const t = new Telemetry(sink);
  assert.equal((await post(t)).code, '4.01');
  assert.equal((await post(t, 'door')).code, '2.04');
  assert.deepEqual([got[0].device, got[0].format, atob(got[0].data)], ['door', 50, '{"t":1}']);
  ok = false;
  const r = await post(t, 'door');
  const maxAge = r.options.find(([n]) => n === 14)[1][0];
  assert.ok(r.code === '5.03' && maxAge >= 5 && maxAge <= 30);
  ok = true;
  assert.equal((await post(new Telemetry(sink, { anonymous: true }))).code, '2.04');
});
