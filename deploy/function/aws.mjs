import { dynamoStore } from 'coap-verified';
import { createApp } from './app.mjs';
import { secure } from './secure.mjs';

const token = process.env.COAP_TOKEN ?? '';
const table = process.env.COAP_TABLE;

async function encrypted(app) {
  // The Lambda runtime has this package.
  const { DynamoDB } = await import('@aws-sdk/client-dynamodb');
  const client = new DynamoDB({});
  return secure(app, token, dynamoStore(client, table), async (id) => {
    const { Item } = await client.getItem({ TableName: table, Key: { id: { S: id } }, ConsistentRead: true });
    return Item && { name: Item.name.S, secret: Item.secret.S };
  });
}

const app = createApp(token);
export const handler = (table ? await encrypted(app) : app).lambda;
