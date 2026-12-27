// The TypeScript server for test_typescript_and_python_share_a_device. One JSON message on each line.
import { createInterface } from 'node:readline';
import { CoapApp, SecureApp, decode, memoryStore } from '../../typescript/dist/index.js';

const store = memoryStore();
const keys = () => ({ name: 'front-door', masterSecret: Uint8Array.from({ length: 16 }, (_, i) => i + 1) });
const inner = new CoapApp().put('/lock', () => { throw new Error('the last block goes to Python'); }).post('/log', () => 'n'.repeat(1000)).get('/lamp é', () => 'from node', { obs: true });
const app = new SecureApp(inner, { keys, store, push: () => true });
const operations = {
  load: ({ key }) => store.load(key),
  save: ({ key, data, version }) => store.save(key, data, version ?? undefined),
  handle: async ({ data }) => Buffer.from(await app.handle(Buffer.from(data, 'hex'))).toString('hex'),
  async observe({ data }) {
    const m = decode(Buffer.from(data, 'hex'));
    const raw = { kind: 'request', method: Number(m.code.split('.')[1]), path: [], query: [], options: m.options, payload: m.payload };
    return (await app.answer(raw, 'from-node')).code;
  },
};
for await (const line of createInterface({ input: process.stdin })) {
  const message = JSON.parse(line);
  console.log(JSON.stringify({ result: (await operations[message.op](message)) ?? null }));
}
