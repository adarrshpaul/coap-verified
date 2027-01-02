// The same programs as in examples/*.rs, with the TypeScript package. See programs.py.
import { readFileSync } from 'node:fs';
import { setTimeout as sleep } from 'node:timers/promises';

const dist = new URL('../../bindings/typescript/dist/', import.meta.url);
const load = (name) => import(new URL(`${name}.js`, dist));
const [{ CoapApp, CoapResponse }, { serveUdp }, { connect }] = await Promise.all(['index', 'udp', 'client'].map(load));

const [program, ...args] = process.argv.slice(2);
// Nobody on the network can send from a loopback address, and aiocoap has no Echo option here.
const verifyAddresses = false;

const split = (address) => {
  const at = address.lastIndexOf(':');
  return { host: address.slice(0, at), port: Number(address.slice(at + 1)) };
};
const serve = async (app, address) => {
  const server = await serveUdp(app, { ...split(address), verifyAddresses });
  console.log(`listening on ${address}`);
  return server;
};

const programs = {
  async dtls(role, address, ...more) {
    const read = (name) => readFileSync(name, 'utf8');
    const own = ([chain, key]) => ({ chain: read(chain), key: read(key) });
    const [identity, key] = ['lamp-7', Buffer.from('public test key!')];
    if (role === 'serve') {
      const { serveDtls } = await load('dtls');
      const app = new CoapApp();
      app.get('/clock', () => String(Math.floor(process.uptime())), { obs: true });
      app.get('/large', () => new Uint8Array(3000).fill(0xff));
      app.post('/echo', (r) => r.payload);
      const server = await serveDtls(app, {
        ...split(address),
        devices: { [identity]: key },
        ...(more[0] && { certificate: own(more) }),
        ...(more[2] && { clientCa: read(more[2]) }),
        onConnect: (s) => console.log(`connected: "${s.identity ?? ''}" with DTLS ${s.version.replace('.', '')}`),
      });
      console.log(`listening on ${address}`);
      setInterval(() => server.notify('/clock'), 1000);
      return;
    }
    const [path, name, ca, ...mine] = more;
    const dtls = name ? { server: name, ca: read(ca), ...(mine[0] && { certificate: own(mine) }) } : { identity, key };
    const client = await connect(`coaps://${address}`, { dtls });
    try {
      const r = await client.get(`/${path}`);
      console.log(r.code, Buffer.from(r.payload).toString());
    } finally {
      client.close();
    }
  },

  async directory(first, address, name, links) {
    const { Registration, ResourceDirectory } = await load('directory');
    if (first !== 'register') return serve(new ResourceDirectory({ fresh: false, simple: true }), first);
    console.log('registering');
    const device = new Registration(await connect(`coap://${address}`), name, links);
    await device.ready();
    console.log(`registered: ${device.registered}`);
  },

  async proxy(address, flag) {
    const { serveProxy } = await load('proxy');
    await serveProxy({ ...split(address), allowInternal: flag === '--allow-internal' });
    console.log(`listening on ${address}`);
  },

  async ace(address) {
    const { readRevoked, TokenApp } = await load('ace');
    const app = new CoapApp();
    let lamp = 'off';
    app.get('/name', () => 'a lamp');
    app.get('/lamp', () => lamp, { obs: true });
    app.put('/lamp', (r) => {
      lamp = r.text();
      setImmediate(() => server.notify('/lamp'));
    });
    class Device extends TokenApp {
      async dispatch(raw, ...more) {
        if (raw.path[0] !== 'test-revoke') return super.dispatch(raw, ...more);
        // Only for the test. A real device observes this list at its authorization server.
        await this.revoke(readRevoked(raw.payload));
        return new CoapResponse(null, { code: '2.04' });
      }
    }
    const device = new Device(app, {
      key: Buffer.from('public test key!'),
      audience: 'lamp-7',
      tokenAddress: 'coaps://as.example/token',
      public: { '/name': ['GET'] },
    });
    const server = await serve(device, address);
  },

  async dns(address, upstream) {
    const { handler, udpResolver } = await load('dns');
    const { host, port } = split(upstream);
    const app = new CoapApp();
    app.route('FETCH', '/', handler(udpResolver(host, port)));
    await serve(app, address);
  },

  async secure(address) {
    const { SecureApp, memoryStore } = await load('index');
    let runs = 0;
    const app = new CoapApp().post('/:up/:down', (r) =>
      r.payload.length === Number(r.params.up) ? String.fromCharCode(97 + runs++).repeat(Number(r.params.down)) : 'damaged');
    const keys = () => ({ name: 'c', masterSecret: Uint8Array.from({ length: 16 }, (_, i) => i + 1) });
    await serve(new SecureApp(app, { keys, store: memoryStore() }), address);
  },

  async renew(role, address, path, count = '1') {
    const { RenewApp } = await load('renew');
    const masterSecret = Uint8Array.from({ length: 16 }, (_, i) => i + 1);
    const masterSalt = Uint8Array.from(Buffer.from('9e7ca92223786340', 'hex'));
    const [server, client] = [Uint8Array.of(1), new Uint8Array()];
    if (role === 'serve') {
      const app = new CoapApp();
      let requests = 0;
      app.get('/time', () => `request ${++requests}`);
      const device = { name: 'client', masterSecret, masterSalt, serverId: server };
      return serve(new RenewApp(app, { keys: (kid) => (kid.length === 0 ? device : undefined) }), address);
    }
    const keys = { masterSecret, masterSalt, clientId: client, serverId: server, numbers: 'renew' };
    const c = await connect(`coap://${address}`, { keys });
    for (let i = 0; i < Number(count); i++) {
      if (i) await sleep(1000);
      const r = await c.get(`/${path}`);
      console.log(`${r.code}: ${r.text()}`);
    }
    c.close();
  },

  async ws(action, uri, path, ...more) {
    const read = (name) => readFileSync(name, 'utf8');
    const [first, second, third] = more;
    const isObs = action === 'observe';
    const [count, ca, server] = isObs ? [Number(first), second, third] : [0, first, second];
    const tls = ca ? { ca: read(ca), ...(server && { server }) } : undefined;
    const c = await connect(uri, tls ? { tls } : {});
    try {
      if (action === 'get') {
        const r = await c.get(path);
        console.error(r.code);
        process.stdout.write(r.payload);
      } else if (action === 'put') {
        const chunks = [];
        for await (const chunk of process.stdin) chunks.push(chunk);
        const r = await c.put(path, Buffer.concat(chunks));
        console.error(r.code);
      } else if (isObs) {
        let seen = 0;
        for await (const { response } of c.observe(path)) {
          process.stdout.write(`${Buffer.from(response.payload).toString()}\n`);
          if (++seen >= count) break;
        }
      } else {
        throw new Error(`unknown action ${action}`);
      }
    } finally {
      c.close();
    }
  },
};

await programs[program](...args);
