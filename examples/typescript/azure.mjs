// Azure Functions, Node.js v4 model.
import { app } from '@azure/functions';
import { createApp } from './app.mjs';

if (!process.env.COAP_TOKEN) throw new Error('COAP_TOKEN is not set');
app.http('coap', {
  methods: ['POST'],
  authLevel: 'anonymous', // COAP_TOKEN protects it.
  handler: createApp(process.env.COAP_TOKEN).azure,
});
