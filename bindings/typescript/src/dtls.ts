// DTLS is larger than all the rest of the core, so it is a WebAssembly file of its own.
import { createSocket, type Socket } from 'node:dgram';
import { isIPv6 } from 'node:net';
import * as core from '#wasm-dtls';
import type { CoapApp, Sender } from './app.js';
import type { Certificates, ClientSocket, SharedKey } from './client.js';
import { delay, Engine, now } from './engine.js';
import type { UdpOptions, UdpServer } from './udp.js';

class HandshakeError extends Error {
  override readonly name = 'HandshakeError';
}

interface ClientStep {
  send: Uint8Array[];
  events: { kind: 'connected' | 'message' | 'closed'; detail?: Uint8Array | string }[];
  at?: number;
}

/** @internal Encrypts what `CoapClient` sends. It makes a new session if the old one ended. */
export class SecureSocket implements ClientSocket {
  readonly #socket: Socket;
  readonly #settings: object;
  #dtls: core.Handle | undefined;
  #connected = false;
  #closed = false;
  #timer: ReturnType<typeof setTimeout> | undefined;
  #message: (bytes: Uint8Array) => void = () => {};
  #error: (error: Error) => void = () => {};

  constructor(socket: Socket, dtls: SharedKey | Certificates, host: string) {
    this.#socket = socket;
    this.#settings = 'identity' in dtls ? dtls : { server: host, ...dtls };
    this.#start();
    socket.on('message', (bytes) => this.#run('receive', bytes));
    // The protocol repeats what is lost.
    socket.on('error', () => {});
    this.#run('poll');
  }

  on(event: 'message' | 'error', listener: ((bytes: Uint8Array) => void) | ((error: Error) => void)): void {
    if (event === 'message') this.#message = listener as (bytes: Uint8Array) => void;
    else this.#error = listener as (error: Error) => void;
  }

  send(bytes: Uint8Array): void {
    if (this.#closed) return;
    if (!this.#dtls) this.#start();
    this.#run('send', bytes);
  }

  reset(): void {
    this.#run('close');
    this.#end();
  }

  close(): void {
    if (this.#closed) return;
    this.reset();
    this.#closed = true;
    // After the last datagram, which tells the server.
    setImmediate(() => this.#socket.close());
  }

  #start(): void {
    this.#dtls = new core.Handle('dtls.client', [this.#settings, now()]);
    this.#connected = false;
  }

  #end(): void {
    clearTimeout(this.#timer);
    this.#dtls?.free();
    this.#dtls = undefined;
  }

  #run(name: string, ...args: unknown[]): void {
    if (!this.#dtls) return;
    const step = this.#dtls.call(name, [...args, now()]) as ClientStep;
    for (const bytes of step.send) this.#socket.send(bytes, () => {});
    clearTimeout(this.#timer);
    if (step.at !== undefined) this.#timer = setTimeout(() => this.#run('poll'), delay(step.at));
    for (const { kind, detail } of step.events) {
      if (kind === 'connected') this.#connected = true;
      if (kind === 'message') this.#message(detail as Uint8Array);
      if (kind === 'closed') {
        const failed = !this.#connected && !this.#closed;
        this.#end();
        if (failed) this.#error(new HandshakeError((detail as string | undefined) ?? 'the server closed the session'));
      }
    }
  }
}

export interface DtlsOptions extends Omit<UdpOptions, 'insecure'> {
  /** Default 5684. */
  port?: number;
  /** Shared keys by device name, with at least 16 random bytes each. See also `addDevice`. */
  devices?: Record<string, Uint8Array>;
  /** For clients that check certificates. PEM; `chain` starts with the one of this server. ECDSA only. */
  certificate?: { chain: string; key: string };
  /**
   * PEM. Then a device without a shared key needs a certificate of this authority, and the name in it
   * is `request.identity`. Without this, everybody can connect, and has no `identity`.
   */
  clientCa?: string;
  /** Default 10,000. */
  maxSessions?: number;
  /** A session ends after this time without a message from the device. Default 24 hours. */
  idleMs?: number;
  /** For example for a log. */
  onConnect?: (session: { identity?: string; from: Sender; version: '1.2' | '1.3' }) => void;
}

export interface DtlsServer extends UdpServer {
  /** Adds a device or changes its key. Sessions with an old key end. */
  addDevice(name: string, key: Uint8Array): void;
  /**
   * Removes the key and ends the sessions. A device with a certificate can connect again: refuse it in
   * `authorize`.
   */
  removeDevice(name: string): void;
}

interface ServerStep {
  send: [string, Uint8Array][];
  events: { kind: 'connected' | 'message' | 'moved' | 'closed'; session: number; version?: number; detail?: Uint8Array | string; proven: boolean }[];
  at?: number;
}

/**
 * Starts a CoAP server on DTLS 1.2 and 1.3 (`coaps`). `request.identity` is the name of the device.
 * A device with a Connection ID keeps its session after it gets a new address.
 */
export async function serveDtls(app: CoapApp, options: DtlsOptions = {}): Promise<DtlsServer> {
  const { port = 5684, host = '127.0.0.1', devices = {}, certificate, clientCa, maxSessions, idleMs } = options;
  const settings = { certificate, client_ca: clientCa, max_sessions: maxSessions, idle_ms: idleMs };
  const dtls = new core.Handle('dtls.server', [settings, now()]);
  const sessions = new Map<string, { identity: string; from: Sender }>();
  let timer: ReturnType<typeof setTimeout> | undefined;
  let closed = false;
  // Another server can have a session with the same number.
  const name = crypto.randomUUID();
  const socket = createSocket(isIPv6(host) ? 'udp6' : 'udp4');

  const senderOf = (session: number): Sender => {
    const peer = (dtls.call('address', [session]) as string | null) ?? '0 ';
    const at = peer.indexOf(' ');
    return { port: Number(peer.slice(0, at)), address: peer.slice(at + 1), session: `${name} ${session}` };
  };
  const run = (name: string, ...args: unknown[]): void => {
    if (closed) return;
    const step = dtls.call(name, args) as ServerStep;
    for (const [peer, bytes] of step.send) {
      const at = peer.indexOf(' ');
      // A send error concerns one peer. The protocol repeats lost messages.
      socket.send(bytes, Number(peer.slice(0, at)), peer.slice(at + 1), () => {});
    }
    clearTimeout(timer);
    if (step.at !== undefined) timer = setTimeout(() => run('poll', now()), delay(step.at));
    for (const { kind, session, version, detail, proven } of step.events) {
      const id = String(session);
      // In the engine, the peer is the number of the session, a space, and the name of the device.
      const peer = `${id} ${sessions.get(id)?.identity ?? ''}`;
      if (kind === 'connected') {
        const [identity, from] = [detail as string, senderOf(session)];
        sessions.set(id, { identity, from });
        const device = { ...(identity && { identity }), from, version: version === 13 ? '1.3' : '1.2' } as const;
        // An error in it, also a later one, must not stop the server.
        (async () => options.onConnect?.(device))().catch((error) => console.error('onConnect failed', error));
      }
      if (kind === 'moved') {
        sessions.get(id)!.from = senderOf(session);
        engine.distrust(peer);
      }
      if (kind === 'closed') {
        sessions.delete(id);
        engine.endPeer(peer);
      }
      if (kind === 'message') {
        // Without a proof of the new address, the engine asks for one before a large answer.
        if (proven) engine.trust(peer);
        engine.receive(peer, detail as Uint8Array);
      }
    }
  };
  const numberOf = (peer: string): string => peer.slice(0, peer.indexOf(' '));
  const engine = new Engine(
    app,
    (peer, bytes) => run('send', Number(numberOf(peer)), bytes, now()),
    options,
    (peer) => sessions.get(numberOf(peer))?.from ?? { address: '', port: 0 },
    (peer) => sessions.get(numberOf(peer))?.identity || undefined,
  );
  const close = () => {
    if (!engine.close()) return;
    for (const id of sessions.keys()) run('close', Number(id));
    closed = true;
    clearTimeout(timer);
    dtls.free();
    // After the last datagrams, which tell the devices.
    setImmediate(() => socket.close());
  };
  try {
    for (const [name, key] of Object.entries(devices)) run('add', name, key);
    socket.on('message', (bytes, from) => run('receive', `${from.port} ${from.address}`, bytes, now()));
    await new Promise<void>((resolve, reject) => {
      socket.once('error', reject);
      socket.bind(port, host, () => {
        socket.off('error', reject);
        socket.on('error', (error) => console.error('UDP socket error', error));
        resolve();
      });
    });
  } catch (error) {
    close();
    throw error;
  }
  return {
    port: socket.address().port,
    notify: (path) => engine.notify(path),
    addDevice: (name, key) => run('add', name, key),
    removeDevice: (name) => run('remove', name),
    close,
  };
}
