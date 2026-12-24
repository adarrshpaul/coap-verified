import { createSocket, type Socket } from 'node:dgram';
import { isIPv4, isIPv6 } from 'node:net';
import * as core from '#wasm';
import type { CoapApp, RawRequest } from './app.js';
import { parseCode } from './message.js';

export interface UdpOptions {
  port?: number;
  host?: string;
  /** Largest joined upload in bytes. Default 1 MiB. */
  maxBody?: number;
  /**
   * There is no encryption, so an address that other computers can reach needs `true`.
   * Use coap-gateway for DTLS.
   */
  insecure?: boolean;
  /**
   * A new client gets small blocks and cannot observe until it proves its address with an Echo
   * option (RFC 9175). `false` permits clients that do not have this option, such as aiocoap,
   * but then a false sender address can direct data at a victim. Default `true`.
   */
  verifyAddresses?: boolean;
}

export interface UdpServer {
  readonly port: number;
  /**
   * Runs the handler again for each client that observes `path`, and sends the new state.
   * The route must have the attribute `obs: true`.
   */
  notify(path: string): Promise<void>;
  close(): void;
}

interface Datagram {
  peer: string;
  bytes: Uint8Array;
}

/** Starts a CoAP server on UDP, with deduplication, retransmission and block-wise transfer. */
export async function serveUdp(app: CoapApp, options: UdpOptions = {}): Promise<UdpServer> {
  const { port = 5683, host = '127.0.0.1', maxBody = 1024 * 1024 } = options;
  const loopback = host === 'localhost' || host === '::1' || (isIPv4(host) && host.startsWith('127.'));
  if (!loopback && !options.insecure) {
    throw new Error(`${host} is open to the network without encryption: set insecure, or use coap-gateway`);
  }
  const secret = crypto.getRandomValues(new Uint8Array(16));
  const endpoint = new core.UdpEndpoint(secret, app.recognize, maxBody, options.verifyAddresses ?? true);
  const socket: Socket = createSocket(isIPv6(host) ? 'udp6' : 'udp4');
  let timer: NodeJS.Timeout | undefined;
  let closed = false;
  const now = () => Math.floor(performance.now());

  const send = ({ peer, bytes }: Datagram) => {
    const at = peer.indexOf(' ');
    // A send error concerns one peer. The protocol repeats lost messages.
    socket.send(bytes, Number(peer.slice(0, at)), peer.slice(at + 1), () => {});
  };
  const schedule = () => {
    clearTimeout(timer);
    // A handler can close the server.
    if (closed) return;
    const at = endpoint.next_deadline();
    if (at === undefined) return;
    timer = setTimeout(() => {
      for (const datagram of endpoint.poll(now()) as Datagram[]) send(datagram);
      schedule();
    }, Math.max(at - now(), 1));
  };
  const run = async (raw: RawRequest & { id: number }) => {
    const r = await app.dispatch(raw, undefined, true);
    if (closed) return;
    const code = parseCode(r.code);
    const sent = endpoint.complete(raw.id, code, r.options, r.payload, now()) as Datagram | undefined;
    if (sent) send(sent);
    schedule();
  };

  const notify = async (path: string) => {
    if (closed) return;
    const wanted = JSON.stringify(path.split('/').filter(Boolean));
    const open = endpoint.observers() as (RawRequest & { id: number })[];
    const changed = open.filter((raw) => JSON.stringify(raw.path) === wanted);
    await Promise.all(
      changed.map(async (raw) => {
        const r = await app.dispatch(raw, undefined, true);
        if (closed) return;
        const code = parseCode(r.code);
        const sent = endpoint.notify(raw.id, code, r.options, r.payload, now()) as Datagram | undefined;
        if (sent) send(sent);
      }),
    );
    schedule();
  };

  socket.on('message', (bytes, from) => {
    const peer = `${from.port} ${from.address}`;
    const event = endpoint.receive(peer, bytes, now()) as
      | (RawRequest & { id: number })
      | { kind: 'reply'; bytes: Uint8Array }
      | { kind: 'ignore' };
    if (event.kind === 'reply') send({ peer, bytes: event.bytes });
    if (event.kind === 'request') {
      run(event).catch((error) => console.error('CoAP reply failed', error));
    }
    schedule();
  });
  await new Promise<void>((resolve, reject) => {
    socket.once('error', reject);
    socket.bind(port, host, () => {
      socket.off('error', reject);
      socket.on('error', (error) => console.error('UDP socket error', error));
      resolve();
    });
  });
  return {
    port: socket.address().port,
    notify,
    close() {
      if (closed) return;
      closed = true;
      clearTimeout(timer);
      socket.close();
      endpoint.free();
    },
  };
}
