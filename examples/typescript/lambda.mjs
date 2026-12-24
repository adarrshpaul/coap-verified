// AWS Lambda with a function URL.
import { createApp } from './app.mjs';

if (!process.env.COAP_TOKEN) throw new Error('COAP_TOKEN is not set');
export const handler = createApp(process.env.COAP_TOKEN).lambda;
