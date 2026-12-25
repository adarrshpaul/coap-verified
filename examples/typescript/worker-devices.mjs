// CoAP on Cloudflare Workers with encryption and one Durable Object for each device.
// Local test: npx wrangler dev -c wrangler.devices.toml
import { DurableObject, env } from 'cloudflare:workers';
import { SecureApp, durableStore } from 'coap-verified';
import { DeviceRouter } from 'coap-verified/workers-devices';
import { serveUdpFlow } from 'coap-verified/workers-udp';
import { createApp } from './app.mjs';

// DEVICES is a Worker secret: {"door-1": "<32 hex digits>"}. For many devices, use D1 or KV here.
const secrets = JSON.parse(env.DEVICES ?? '{}');
const nameOf = (kid) => new TextDecoder().decode(kid);
const find = (kid) => {
  const name = nameOf(kid);
  if (!Object.hasOwn(secrets, name)) return undefined;
  return { name, masterSecret: Uint8Array.from(secrets[name].match(/../g), (b) => parseInt(b, 16)) };
};

export class Device extends DurableObject {
  #app = new SecureApp(createApp(), { keys: find, store: durableStore(this.ctx.storage) });

  answer(request) {
    return this.#app.answer(request);
  }

  /** Call this when you remove the device. */
  revoke(kid) {
    return this.#app.revoke(kid);
  }
}

const router = new DeviceRouter({
  namespace: () => env.DEVICE,
  isKnown: (kid) => find(kid) !== undefined,
  // For callers over HTTP, such as coap-gateway. Without the secret, all of them are refused.
  token: () => env.COAP_TOKEN,
});

export default { connect: serveUdpFlow(router), fetch: router.fetch };
