import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { test } from 'node:test';
import { CoapApp, CoapResponse, decode, encode } from 'coap-verified';

const TOKEN = 'test-token';
const auth = `Bearer ${TOKEN}`;
const text = (s) => new TextEncoder().encode(s);

const app = new CoapApp({ token: TOKEN })
  .get('/sensors/:id', (r) => ({ id: r.params.id, unit: r.query.unit }), { rt: 'x' })
  .get('/temperature', () => '22.3 C', { rt: 'temperature' })
  .get('/large', () => new Uint8Array(5000).fill(255))
  .post('/echo', (r) => r.payload)
  .post('/text', (r) => void r.text())
  .post('/json', (r) => void r.json())
  .post('/broken', () => { throw new Error('expected in this test'); })
  .post('/bad-code', () => new CoapResponse(null, { code: '0.01' }))
  .delete('/temperature', () => undefined);

const request = (code, path, more = {}) =>
  encode({
    code,
    messageId: 7,
    token: text('tk'),
    ...more,
    options: [...path.split('/').map((s) => [11, text(s)]), ...(more.options ?? [])],
  });
const ask = async (...args) => decode(await app.handle(request(...args)));

test('messages round trip and bad input throws', () => {
  const m = decode(request('0.02', 'a/b', { payload: Uint8Array.of(255, 0) }));
  assert.deepEqual([m.type, m.code, m.messageId, m.options.length], ['CON', '0.02', 7, 2]);
  assert.deepEqual(m.payload, Uint8Array.of(255, 0));
  assert.throws(() => decode(Uint8Array.of(0x40, 1, 0, 1, 0xff)), /payload marker/);
  assert.throws(() => encode({ code: '9.99' }), TypeError);
  assert.throws(() => encode({ code: '0.01', options: [[70000, text('')]] }), /65535/);
});

test('routes, parameters and result types', async () => {
  const r = await ask('0.01', 'sensors/a%2Fb', { options: [[15, text('unit=c')]] });
  assert.equal(new TextDecoder().decode(r.payload), '{"id":"a%2Fb","unit":"c"}');
  assert.deepEqual([r.type, r.code, r.messageId], ['ACK', '2.05', 7]);
  assert.deepEqual(r.token, text('tk'));
  assert.equal((await ask('0.02', 'echo', { payload: text('hi') })).code, '2.04');
  assert.equal((await ask('0.04', 'temperature')).code, '2.02');
  assert.equal((await ask('0.03', 'temperature')).code, '4.05');
  assert.equal((await ask('0.01', 'nothing')).code, '4.04');
  assert.equal((await ask('0.01', '__proto__')).code, '4.04');
});

test('handler errors do not reach the client', async (t) => {
  const log = t.mock.method(console, 'error', () => {});
  for (const path of ['broken', 'bad-code']) {
    const r = await ask('0.02', path);
    assert.deepEqual([r.code, r.payload.length], ['5.00', 0]);
  }
  assert.equal(log.mock.callCount(), 2);
});

test('a bad payload is the fault of the client', async (t) => {
  const log = t.mock.method(console, 'error', () => {});
  // The Python package has the same table.
  for (const [path, payload, code] of [
    ['text', Uint8Array.of(0xff), '4.00'],
    ['text', text('é'), '2.04'],
    ['json', Uint8Array.of(0xff), '4.00'],
    ['json', text('{'), '4.00'],
    ['json', text('NaN'), '4.00'],
    ['json', text('[-Infinity]'), '4.00'],
    ['json', text('['.repeat(200_000)), '4.00'],
    ['json', Uint8Array.of(0xef, 0xbb, 0xbf, 0x7b, 0x7d), '2.04'],
  ]) {
    assert.equal((await ask('0.02', path, { payload })).code, code, path);
  }
  assert.equal(log.mock.callCount(), 0);
});

test('protocol rules come from the core', async () => {
  assert.equal((await ask('0.01', 'temperature', { options: [[99, text('')]] })).code, '4.02');
  assert.deepEqual(await app.handle(Uint8Array.of(0x40, 0, 1, 2)), Uint8Array.of(0x70, 0, 1, 2));
  assert.equal(await app.handle(Uint8Array.of(0x60, 0, 1, 2)), undefined);
  const block = await ask('0.01', 'large');
  assert.equal(block.payload.length, 1024);
  assert.ok(block.options.some(([n]) => n === 23));
});

test('discovery', async () => {
  const r = await ask('0.01', '.well-known/core');
  const body = new TextDecoder().decode(r.payload);
  assert.equal(body, '</temperature>;rt="temperature",</large>,</echo>,</text>,</json>,</broken>,</bad-code>');
});

/** Each platform must give the same answer and refuse the same callers. */
const platforms = {
  async fetch(method, authorization, body) {
    const headers = authorization ? { authorization } : {};
    const init = { method, headers, body: method === 'POST' ? body : undefined };
    const r = await app.fetch(new Request('https://x.test/', init));
    return [r.status, new Uint8Array(await r.arrayBuffer())];
  },
  async lambdaUrl(method, authorization, body) {
    const r = await app.lambda({
      headers: { authorization },
      requestContext: { http: { method } },
      body: Buffer.from(body).toString('base64'),
      isBase64Encoded: true,
    });
    return [r.statusCode, new Uint8Array(Buffer.from(r.body, 'base64'))];
  },
  async lambdaRestApi(httpMethod, Authorization, body) {
    const r = await app.lambda({
      headers: { Authorization },
      httpMethod,
      body: Buffer.from(body).toString('base64'),
      isBase64Encoded: true,
    });
    return [r.statusCode, new Uint8Array(Buffer.from(r.body, 'base64'))];
  },
  async azure(method, authorization, body) {
    const r = await app.azure({
      method,
      headers: new Headers(authorization ? { authorization } : {}),
      arrayBuffer: async () => body.slice().buffer,
    });
    return [r.status, r.body];
  },
  async node(method, authorization, body) {
    const server = createServer(app.node).listen(0, '127.0.0.1');
    await new Promise((resolve) => server.once('listening', resolve));
    try {
      const r = await fetch(`http://127.0.0.1:${server.address().port}/`, {
        method,
        headers: authorization ? { authorization } : {},
        body: method === 'POST' ? body : undefined,
      });
      return [r.status, new Uint8Array(await r.arrayBuffer())];
    } finally {
      server.close();
    }
  },
};

for (const [name, send] of Object.entries(platforms)) {
  test(`platform: ${name}`, async () => {
    const [status, body] = await send('POST', auth, request('0.01', 'large'));
    assert.equal(status, 200);
    // HTTP is reliable, so the full body travels in one message.
    assert.equal(decode(body).payload.length, 5000);
    for (const wrong of [undefined, '', 'Bearer ', 'Bearer test-tokem', `${auth}x`]) {
      assert.equal((await send('POST', wrong, request('0.01', 'large')))[0], 401);
    }
    assert.equal((await send('GET', auth, new Uint8Array()))[0], 405);
    // An acknowledgement needs no answer.
    assert.equal((await send('POST', auth, Uint8Array.of(0x60, 0, 0, 1)))[0], 204);
  });
}

test('a missing secret refuses every call', async () => {
  assert.throws(() => new CoapApp({ token: '' }), TypeError);
  const closed = new CoapApp({ token: (env) => env?.SECRET }).get('/a', () => 'a');
  const post = (headers, env) =>
    closed.fetch(new Request('https://x.test/', { method: 'POST', headers, body: request('0.01', 'a') }), env);
  assert.equal((await post({}, {})).status, 401);
  assert.equal((await post({ authorization: 'Bearer undefined' }, {})).status, 401);
  assert.equal((await post({ authorization: 'Bearer s' }, { SECRET: 's' })).status, 200);
});

test('large HTTP bodies are refused', async () => {
  const [status] = await platforms.node('POST', auth, new Uint8Array(3 * 1024 * 1024));
  assert.equal(status, 413);
});
