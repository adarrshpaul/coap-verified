// CoAP on Cloudflare Workers with encryption and one Durable Object for each device.
// Local test: npx wrangler dev -c wrangler.devices.toml
import { DurableObject, env } from 'cloudflare:workers';
import { SecureApp, deviceName, durableStore } from 'coap-verified';
import { DeviceRouter } from 'coap-verified/workers-devices';
import { DeviceSockets } from 'coap-verified/workers-sockets';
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
  #sockets = new DeviceSockets(this.ctx);
  // The device observes /target over a WebSocket. It gets each change without asking.
  #app = new SecureApp(
    createApp().get('/target', async () => (await this.ctx.storage.get('target')) ?? 'none', { obs: true }),
    { keys: find, store: durableStore(this.ctx.storage), push: this.#sockets.push },
  );

  answer(request) {
    return this.#app.answer(request);
  }

  /** Returns how many connections of the device got the new value. */
  async setTarget(kid, value) {
    await this.ctx.storage.put('target', value);
    return this.#app.notify(kid, '/target');
  }

  /** Call this when you remove the device. */
  async revoke(kid) {
    await this.#app.revoke(kid);
    this.#sockets.closeAll();
  }

  fetch(request) {
    return this.#sockets.accept(request);
  }

  webSocketMessage(ws, data) {
    return this.#sockets.message(this.#app, ws, data);
  }

  webSocketClose(ws) {
    return this.#sockets.closed(this.#app, ws);
  }
}

const router = new DeviceRouter({
  namespace: () => env.DEVICE,
  isKnown: (kid) => find(kid) !== undefined,
  sockets: true,
  // For callers over HTTP, such as coap-gateway. Without the secret, all of them are refused.
  token: () => env.COAP_TOKEN,
});

/** For your own systems: PUT /devices/<name>/target with the token. */
async function setTarget(request, name) {
  const { subtle } = crypto;
  const hash = (s) => subtle.digest('SHA-256', new TextEncoder().encode(s));
  const [a, b] = await Promise.all([hash(request.headers.get('authorization') ?? ''), hash(`Bearer ${env.COAP_TOKEN}`)]);
  if (!env.COAP_TOKEN || !subtle.timingSafeEqual(a, b)) return new Response(null, { status: 401 });
  const kid = new TextEncoder().encode(name);
  if (!find(kid)) return new Response(null, { status: 404 });
  const id = env.DEVICE.idFromName(deviceName({ kid }));
  return Response.json({ notified: await env.DEVICE.get(id).setTarget(kid, await request.text()) });
}

export default {
  connect: serveUdpFlow(router),
  fetch(request) {
    const name = /^\/devices\/([^/]+)\/target$/.exec(new URL(request.url).pathname)?.[1];
    return name && request.method === 'PUT' ? setTarget(request, decodeURIComponent(name)) : router.fetch(request);
  },
};
