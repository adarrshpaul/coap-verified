import { createSocket, type Socket } from 'node:dgram';
import { isIPv4, isIPv6 } from 'node:net';
import type { CoapApp, Sender } from './app.js';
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

function senderOf(peer: string): Sender {
  const at = peer.indexOf(' ');
  return { port: Number(peer.slice(0, at)), address: peer.slice(at + 1) };
}

/** True for an address that only programs on this computer can reach. */
export const isLoopback = (host: string): boolean =>
  host === 'localhost' || host === '::1' || (isIPv4(host) && host.startsWith('127.'));

/** @internal Opens the port of a server. */
export async function listen(socket: Socket, port: number, host: string): Promise<void> {
  await new Promise<void>((resolve, reject) => {
    socket.once('error', reject);
    socket.bind(port, host, () => {
      socket.off('error', reject);
      socket.on('error', (error) => console.error('UDP socket error', error));
      resolve();
    });
  });
  try {
    // Linux has space for about 220 small datagrams, too few if all devices of a plant come back at the same moment.
    socket.setRecvBufferSize(4 << 20);
  } catch {
    // This system permits less.
  }
}

/** Starts a CoAP server on UDP, with deduplication, retransmission and block-wise transfer. */
export async function serveUdp(app: CoapApp, options: UdpOptions = {}): Promise<UdpServer> {
  const { port = 5683, host = '127.0.0.1' } = options;
  if (!isLoopback(host) && !app.encrypted && !options.insecure) {
    throw new Error(`${host} is open to the network without encryption: use SecureApp or coap-gateway, or set insecure`);
  }
  const socket: Socket = createSocket(isIPv6(host) ? 'udp6' : 'udp4');
  const engine = new Engine(
    app,
    (peer, bytes) => {
      const { address, port } = senderOf(peer);
      // A send error concerns one peer. The protocol repeats lost messages.
      socket.send(bytes, port, address, () => {});
    },
    options,
    senderOf,
  );
  socket.on('message', (bytes, from) => engine.receive(`${from.port} ${from.address}`, bytes));
  await listen(socket, port, host);
  return {
    port: socket.address().port,
    notify: (path) => engine.notify(path),
    close() {
      if (engine.close()) socket.close();
    },
  };
}
