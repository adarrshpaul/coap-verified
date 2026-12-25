// The same programs as in examples/*.rs, with the TypeScript package. See programs.py.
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
};

await programs[program](...args);
