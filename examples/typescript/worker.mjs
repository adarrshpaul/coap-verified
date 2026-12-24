// Cloudflare Workers. Set the secret: npx wrangler secret put COAP_TOKEN
import { createApp } from './app.mjs';

export default { fetch: createApp((env) => env.COAP_TOKEN).fetch };
