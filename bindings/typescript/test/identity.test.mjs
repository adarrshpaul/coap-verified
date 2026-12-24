import assert from 'node:assert/strict';
import { test } from 'node:test';
import { CoapApp, decode, encode } from 'coap-verified';

const body = encode({ code: '0.01', messageId: 1, options: [[11, new TextEncoder().encode('me')]] });
const who = async (app, headers) => {
  const reply = await app.fetch(new Request('https://x.test/', { method: 'POST', headers, body }));
  if (reply.status !== 200) return reply.status;
  return new TextDecoder().decode(decode(new Uint8Array(await reply.arrayBuffer())).payload);
};
const make = (options) => new CoapApp(options).get('/me', (r) => r.identity ?? 'nobody');

test('the device name needs a valid token', async () => {
  const name = { 'coap-identity': 'sensor-1' };
  const app = make({ token: 's' });
  assert.equal(await who(app, { ...name, authorization: 'Bearer s' }), 'sensor-1');
  assert.equal(await who(app, { authorization: 'Bearer s' }), 'nobody');
  assert.equal(await who(app, { ...name, authorization: 'Bearer x' }), 401);
  // Without a token anyone can call the function, so the name proves nothing.
  assert.equal(await who(make(), name), 'nobody');
  const event = {
    headers: { 'Coap-Identity': 'sensor-1', Authorization: 'Bearer s' },
    httpMethod: 'POST',
    body: Buffer.from(body).toString('base64'),
    isBase64Encoded: true,
  };
  const reply = decode(new Uint8Array(Buffer.from((await app.lambda(event)).body, 'base64')));
  assert.equal(new TextDecoder().decode(reply.payload), 'sensor-1');
});
