import { createSocket, type Socket } from 'node:dgram';
import { isIPv4, isIPv6 } from 'node:net';
import type { CoapApp } from './app.js';
import { Engine } from './engine.js';

export interface UdpOptions {
  port?: number;
  host?: string;
  /** Largest joined upload in bytes. Default 1 MiB. */
  maxBody?: number;
  /**
   * For an app without `SecureApp`, an address that other computers can reach needs `true`.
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

/** Starts a CoAP server on UDP, with deduplication, retransmission and block-wise transfer. */
export async function serveUdp(app: CoapApp, options: UdpOptions = {}): Promise<UdpServer> {
  const { port = 5683, host = '127.0.0.1' } = options;
  const loopback = host === 'localhost' || host === '::1' || (isIPv4(host) && host.startsWith('127.'));
  if (!loopback && !app.encrypted && !options.insecure) {
    throw new Error(`${host} is open to the network without encryption: use SecureApp or coap-gateway, or set insecure`);
  }
  const socket: Socket = createSocket(isIPv6(host) ? 'udp6' : 'udp4');
  const engine = new Engine(
    app,
    (peer, bytes) => {
      const at = peer.indexOf(' ');
      // A send error concerns one peer. The protocol repeats lost messages.
      socket.send(bytes, Number(peer.slice(0, at)), peer.slice(at + 1), () => {});
    },
    options,
  );
  socket.on('message', (bytes, from) => engine.receive(`${from.port} ${from.address}`, bytes));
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
    notify: (path) => engine.notify(path),
    close() {
      if (engine.close()) socket.close();
    },
  };
}
