import { createApp } from './app.mjs';

export const handler = createApp(process.env.COAP_TOKEN ?? '').lambda;
