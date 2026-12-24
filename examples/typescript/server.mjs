// Google Cloud Run, or any container. Cloud Run sets PORT.
import { createServer } from 'node:http';
import { createApp } from './app.mjs';

if (!process.env.COAP_TOKEN) throw new Error('COAP_TOKEN is not set');
const app = createApp(process.env.COAP_TOKEN);
createServer(app.node).listen(Number(process.env.PORT ?? 8080));
