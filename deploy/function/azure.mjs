import { TableClient } from '@azure/data-tables';
import { app as azure } from '@azure/functions';
import { azureTableStore } from 'coap-verified';
import { createApp } from './app.mjs';
import { secure } from './secure.mjs';

const token = process.env.COAP_TOKEN ?? '';
const connection = process.env.COAP_TABLE_CONNECTION;

function encrypted(app) {
  // Only the emulator on this computer has no TLS.
  const allowInsecureConnection = connection === 'UseDevelopmentStorage=true';
  const table = TableClient.fromConnectionString(connection, 'oscore', { allowInsecureConnection });
  return secure(app, token, azureTableStore(table), (id) =>
    table.getEntity(id, 'coap').catch((error) => {
      if (error.statusCode === 404) return undefined;
      throw error;
    }),
  );
}

const app = createApp(token);
azure.http('coap', {
  methods: ['POST'],
  authLevel: 'anonymous', // COAP_TOKEN protects it.
  handler: (connection ? encrypted(app) : app).azure,
});
