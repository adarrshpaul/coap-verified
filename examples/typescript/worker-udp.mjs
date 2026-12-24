// Cloudflare Workers with UDP (beta). Local test: npx wrangler dev -c wrangler.udp.toml
import { serveUdpFlow } from 'coap-verified/workers-udp';
import { createApp } from './app.mjs';

export default {
  connect: serveUdpFlow(createApp(), { insecure: true }),
  fetch: () => new Response('CoAP is on UDP port 5683\n'),
};
