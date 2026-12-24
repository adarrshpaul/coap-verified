import { createApp } from './app.mjs';

export default { fetch: createApp((env) => env.COAP_TOKEN).fetch };
