import { firestoreStore } from 'coap-verified';
import { createApp } from './app.mjs';
import { secure } from './secure.mjs';

const token = process.env.COAP_TOKEN ?? '';
const databaseId = process.env.COAP_DATABASE;

async function encrypted(app) {
  const { Firestore } = await import('@google-cloud/firestore');
  const devices = new Firestore({ databaseId }).collection('coap');
  return secure(app, token, firestoreStore(devices), async (id) => (await devices.doc(id).get()).data());
}

const app = createApp(token);
export const coap = (databaseId ? await encrypted(app) : app).node;
