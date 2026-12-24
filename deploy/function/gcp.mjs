import { createApp } from './app.mjs';

export const coap = createApp(process.env.COAP_TOKEN ?? '').node;
