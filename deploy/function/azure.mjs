import { app } from '@azure/functions';
import { createApp } from './app.mjs';

app.http('coap', {
  methods: ['POST'],
  authLevel: 'anonymous', // COAP_TOKEN protects it.
  handler: createApp(process.env.COAP_TOKEN ?? '').azure,
});
