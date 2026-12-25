import { createSocket, type Socket } from 'node:dgram';
import { lookup } from 'node:dns/promises';
import { isIP, isIPv6 } from 'node:net';
import { CoapRequest, CoapResponse, type RawRequest } from './app.js';
import { now } from './engine.js';
import { toPlain } from './sealed.js';
import { isLoopback } from './udp.js';
import { call, Handle, random, toCore } from './values.js';

export interface ProxyOptions {
  port?: number;
  host?: string;
  /** An address that other computers can reach needs `true`: there is no encryption to the proxy. */
  insecure?: boolean;
  /**
   * Permits servers on this computer and on local networks. The default is `false`: a stranger
   * could use the proxy to reach them.
   */
  allowInternal?: boolean;
  /** See `UdpOptions.verifyAddresses`. Default: `true`, except on a loopback address. */
  verifyAddresses?: boolean;
  /** For the text of a 5.08 response, without spaces. Default `proxy`. */
  name?: string;
  /** The names and addresses of this proxy itself, in lower case. */
  hosts?: string[];
  /** Default 16. */
  hopLimit?: number;
  /** Default 1,000. */
  maxCacheEntries?: number;
  /** Default 8 MiB. */
  maxCacheBytes?: number;
  /** Then the client gets a 5.04. Default 50,000. */
  timeoutMs?: number;
  /** Servers at the same time. Default 1,000. */
  maxServers?: number;
  /** Largest body in bytes. Default 1 MiB. */
  maxBody?: number;
  /**
   * For requests that do not name a server: returns the address of one, for example
   * `coap://10.0.0.7:5683`, or `undefined` for a 4.04. The clients then need no proxy options.
   * `allowInternal` and `permit` do not apply, because you choose the server and not a client.
   */
  reverse?: (request: CoapRequest) => string | undefined;
  /**
   * Return `false` to refuse a server. It gets the name from the request and the address that the
   * proxy found for it.
   */
  permit?: (host: string, address: string, port: number) => boolean | Promise<boolean>;
}

export interface ProxyServer {
  readonly port: number;
  close(): void;
}

interface Action {
  client?: string;
  server?: string;
  bytes?: Uint8Array;
  id?: number;
  request?: RawRequest;
  host?: string;
  port?: number;
}

const split = (peer: string): [number, string] => {
  const at = peer.indexOf(' ');
  return [Number(peer.slice(0, at)), peer.slice(at + 1)];
};

async function open(type: 'udp4' | 'udp6', port: number, host: string): Promise<Socket> {
  const socket = createSocket(type);
  await new Promise<void>((resolve, reject) => {
    socket.once('error', reject);
    socket.bind(port, host, () => {
      socket.off('error', reject);
      socket.on('error', (error) => console.error('UDP socket error', error));
      resolve();
    });
  });
  return socket;
}

/**
 * A proxy with a cache, from CoAP to CoAP (RFC 7252 section 5.7). Clients that observe the same
 * resource share one observation.
 */
export async function serveProxy(options: ProxyOptions = {}): Promise<ProxyServer> {
  const { port = 5683, host = '127.0.0.1', insecure, allowInternal = false, permit, reverse, ...settings } = options;
  if (!isLoopback(host) && !insecure) {
    throw new Error(`${host} is open to the network without encryption: set insecure`);
  }
  const proxy = new Handle('proxy', {
    ...toCore(settings),
    reverse: reverse !== undefined,
    verify_addresses: settings.verifyAddresses ?? !isLoopback(host),
  }, random(16));
  const clients = await open(isIPv6(host) ? 'udp6' : 'udp4', port, host);
  const servers4 = await open('udp4', 0, '0.0.0.0');
  const servers6 = await open('udp6', 0, '::').catch(() => undefined);
  let timer: ReturnType<typeof setTimeout> | undefined;
  let closed = false;

  /** The proxy uses exactly the address that this checks, so a second lookup cannot change it. */
  const find = async (name: string, to: number, chosen: boolean): Promise<string | CoapResponse> => {
    let found: string[];
    try {
      found = isIP(name) ? [name] : (await lookup(name, { all: true })).map((a) => a.address);
    } catch {
      return new CoapResponse('unknown host', { code: '5.02' });
    }
    const usable = found.filter((a) => servers6 || !isIPv6(a));
    const address = usable.find((a) => chosen || allowInternal || !call('uri.internal', a));
    if (address === undefined) return new CoapResponse('not a public address', { code: '4.03' });
    if (!chosen && permit && !(await permit(name, address, to))) return new CoapResponse(null, { code: '4.03' });
    return `${to} ${address}`;
  };

  const route = async ({ host, port, request }: Action): Promise<string | CoapResponse> => {
    if (host !== undefined) return port === undefined ? new CoapResponse(null, { code: '5.05' }) : find(host, port, false);
    const server = reverse?.(new CoapRequest(request!, {}));
    if (server === undefined) return new CoapResponse('no such resource', { code: '4.04' });
    const uri = call('uri.parse', server);
    return find(uri.host, uri.port, true);
  };

  const run = (name: string, ...args: unknown[]): void => {
    if (closed) return;
    const { actions, at } = proxy.call(name, now(), ...args) as { actions: Action[]; at: number | null };
    for (const a of actions) {
      if (a.client !== undefined) clients.send(a.bytes!, ...split(a.client), () => {});
      else if (a.server !== undefined) {
        const [to, address] = split(a.server);
        (isIPv6(address) ? servers6 : servers4)?.send(a.bytes!, to, address, () => {});
      } else {
        route(a)
          .catch((error) => {
            console.error('CoAP proxy failed', error);
            return new CoapResponse(null, { code: '5.00' });
          })
          .then((r) => (typeof r === 'string' ? run('forward', a.id, r) : run('complete', a.id, toPlain(r))));
      }
    }
    clearTimeout(timer);
    if (at !== null && at !== undefined) timer = setTimeout(() => run('poll'), Math.max(at - now(), 1));
  };

  clients.on('message', (bytes, from) => run('client', `${from.port} ${from.address}`, bytes));
  for (const s of [servers4, servers6]) {
    s?.on('message', (bytes, from) => run('server', `${from.port} ${from.address}`, bytes));
  }
  return {
    port: clients.address().port,
    close() {
      if (closed) return;
      closed = true;
      clearTimeout(timer);
      for (const s of [clients, servers4, servers6]) s?.close();
      proxy.free();
    },
  };
}
