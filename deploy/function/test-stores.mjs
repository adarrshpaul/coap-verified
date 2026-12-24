// Runs the built functions with `oscore = true` against a local emulator of each database, with the
// real client library of the cloud. Usage: node test-stores.mjs aws azure gcp
//
// Needs: npm run build, and these emulators:
//   aws    DynamoDB Local on port 8000
//   azure  Azurite (tables) on port 10002
//   gcp    Firestore emulator on port 8080
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { rm } from 'node:fs/promises';
import { decode, encode } from 'coap-verified';
import { OscoreKeys } from '../../bindings/typescript/wasm/init.node.js';
import { loadAzure } from './test-azure.mjs';

const none = new Uint8Array();
const TOKEN = 'secret';
process.env.COAP_TOKEN = TOKEN;
const headers = { authorization: `Bearer ${TOKEN}` };

const clouds = {
  async aws() {
    Object.assign(process.env, {
      AWS_REGION: 'eu-west-1',
      AWS_ACCESS_KEY_ID: 'local',
      AWS_SECRET_ACCESS_KEY: 'local',
      AWS_ENDPOINT_URL_DYNAMODB: 'http://127.0.0.1:8000',
      COAP_TABLE: `t-${randomBytes(4).toString('hex')}`,
    });
    const { DynamoDB, waitUntilTableExists } = await import('@aws-sdk/client-dynamodb');
    const client = new DynamoDB({});
    const TableName = process.env.COAP_TABLE;
    await client.createTable({
      TableName,
      BillingMode: 'PAY_PER_REQUEST',
      AttributeDefinitions: [{ AttributeName: 'id', AttributeType: 'S' }],
      KeySchema: [{ AttributeName: 'id', KeyType: 'HASH' }],
    });
    await waitUntilTableExists({ client, maxWaitTime: 30 }, { TableName });
    const { handler } = await import('./dist/aws/index.mjs');
    return {
      put: (id, name, secret) => client.putItem({ TableName, Item: { id: { S: id }, name: { S: name }, secret: { S: secret } } }),
      remove: (id) => client.deleteItem({ TableName, Key: { id: { S: id } } }),
      async call(bytes) {
        const r = await handler({
          version: '2.0',
          headers,
          requestContext: { http: { method: 'POST' } },
          body: Buffer.from(bytes).toString('base64'),
          isBase64Encoded: true,
        });
        assert.equal(r.statusCode, 200);
        return Buffer.from(r.body, 'base64');
      },
    };
  },
  async azure() {
    process.env.COAP_TABLE_CONNECTION = 'UseDevelopmentStorage=true';
    const { TableClient } = await import('@azure/data-tables');
    const table = TableClient.fromConnectionString(process.env.COAP_TABLE_CONNECTION, 'oscore', { allowInsecureConnection: true });
    await table.createTable();
    const { run, dir } = await loadAzure();
    await rm(dir, { recursive: true, force: true });
    return {
      put: (id, name, secret) => table.createEntity({ partitionKey: id, rowKey: 'coap', name, secret }),
      remove: (id) => table.deleteEntity(id, 'coap'),
      async call(bytes) {
        const r = await run({ method: 'POST', headers: new Headers(headers), arrayBuffer: async () => bytes.slice().buffer });
        assert.equal(r.status ?? 200, 200);
        return new Uint8Array(r.body);
      },
    };
  },
  async gcp() {
    Object.assign(process.env, { FIRESTORE_EMULATOR_HOST: '127.0.0.1:8080', GOOGLE_CLOUD_PROJECT: 'local', COAP_DATABASE: '(default)' });
    const { Firestore } = await import('@google-cloud/firestore');
    const devices = new Firestore({ projectId: 'local' }).collection('coap');
    const { coap } = await import('./dist/gcp/index.mjs');
    const { createServer } = await import('node:http');
    const server = createServer(coap).listen(0, '127.0.0.1');
    await new Promise((done) => server.once('listening', done));
    server.unref();
    return {
      put: (id, name, secret) => devices.doc(id).set({ name, secret }),
      remove: (id) => devices.doc(id).delete(),
      async call(body) {
        const r = await fetch(`http://127.0.0.1:${server.address().port}/`, {
          method: 'POST',
          headers: { ...headers, 'content-type': 'application/octet-stream' },
          body,
        });
        assert.equal(r.status, 200);
        return new Uint8Array(await r.arrayBuffer());
      },
    };
  },
};

async function check(cloud) {
  const { put, remove, call } = await clouds[cloud]();
  const [id, secret] = [randomBytes(7), randomBytes(16)];
  const name = 'a-device-with-a-long-name';
  await put(`key-${id.toString('hex')}`, name, secret.toString('hex'));
  const keys = new OscoreKeys(secret, none, id, Uint8Array.of(0x53), undefined);
  let message = 0;
  const make = (code, path, payload) =>
    keys.request(encode({ code, messageId: ++message, token: Uint8Array.of(message), options: [[11, Buffer.from(path)]], payload: Buffer.from(payload) }));
  const read = (r, reply) => {
    const m = decode(keys.response(r.binding, reply));
    return `${m.code} ${Buffer.from(m.payload)}`;
  };

  // The handler writes one line for each command that runs.
  const ran = [];
  const log = console.log;
  console.log = (line) => ran.push(JSON.parse(line));
  try {
    let r = make('0.01', 'me', '');
    assert.equal(read(r, await call(r.bytes)), `2.05 ${name}`);

    for (let i = 1; i <= 5; i++) {
      r = make('0.02', 'telemetry', 'x'.repeat(i));
      const replies = await Promise.all([1, 2, 3, 4].map(() => call(r.bytes)));
      const seen = replies.map((b) => Buffer.from(decode(b).payload).toString('hex'));
      assert.equal(new Set(seen).size, 1, 'all repetitions get the same answer');
      assert.equal(read(r, replies[0]), '2.04 ');
    }
    assert.deepEqual(ran, [1, 2, 3, 4, 5].map((bytes) => ({ device: name, bytes })), 'each command runs one time');

    const many = Array.from({ length: 10 }, () => make('0.02', 'telemetry', '1234567'));
    const replies = await Promise.all(many.map((m) => call(m.bytes)));
    const numbers = replies.map((b) => Buffer.from(decode(b).options.find(([n]) => n === 9)[1]).toString('hex'));
    assert.equal(new Set(numbers).size, many.length, 'no number is used two times');
    many.forEach((m, i) => assert.equal(read(m, replies[i]), '2.04 '));
    assert.equal(ran.length, 15);

    await remove(`key-${id.toString('hex')}`);
    assert.equal(decode(await call(make('0.02', 'telemetry', '1').bytes)).code, '4.01');
    assert.equal(ran.length, 15);
  } finally {
    console.log = log;
  }
  console.log(`ok   ${cloud}: repeated, parallel and removed`);
}

for (const cloud of process.argv.slice(2)) await check(cloud);
process.exit(0);
