// Telemetry through a Cloudflare queue. GET / shows the sizes of the batches that arrived.
import { env } from 'cloudflare:workers';
import { CoapApp } from '../../bindings/typescript/dist/index.js';
import { Telemetry, queueSink } from '../../bindings/typescript/dist/telemetry.js';

const batches = [];
const telemetry = new Telemetry(queueSink(() => env.TELEMETRY), { anonymous: true });
const app = new CoapApp().post('/telemetry', telemetry.handler);

export default {
  fetch: (request) => (request.method === 'GET' ? Response.json(batches) : app.fetch(request)),
  queue: (batch) => void batches.push(batch.messages.map((m) => atob(m.body.data))),
};
