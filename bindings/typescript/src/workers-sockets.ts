import type { PlainResponse, SecureApp } from './secure.js';
import {
  answerSocket,
  deviceFromQuery,
  type SocketDevice,
  socketClosed,
  socketHello,
  socketNotification,
} from './sockets.js';

/** The parts of a Durable Object's `ctx` that this needs. */
interface SocketState {
  acceptWebSocket(ws: any, tags?: string[]): void;
  getWebSockets(tag?: string): any[];
}

interface Attachment {
  id: string;
  kid: Uint8Array;
  kidContext?: Uint8Array;
  since: number;
  proved: boolean;
}

/** Without a limit, anybody who knows an ID could open thousands of connections to its object. */
const MAX_CONNECTIONS = 4;
const OPEN = 1;

/**
 * WebSockets in the Durable Object of a device. The object sleeps between the messages while the
 * connections stay open, so a server can reach a quiet device at any time.
 *
 * Give `push` to the `SecureApp` of the object, and call `accept`, `message` and `closed` from
 * `fetch`, `webSocketMessage` and `webSocketClose`. See `examples/typescript/worker-devices.mjs`.
 *
 * A notification that was sent is not a notification that arrived: a WebSocket does not say when a
 * device lost its network. Let the device read the state again when it connects.
 */
export class DeviceSockets {
  readonly #state: SocketState;

  constructor(state: SocketState) {
    this.#state = state;
  }

  readonly push = (target: string, r: PlainResponse): boolean => {
    const { connection, message } = socketNotification(target, r);
    const ws = this.#state.getWebSockets(connection).find((w) => w.readyState === OPEN);
    if (!ws) return false;
    ws.send(message);
    return true;
  };

  /** Accepts a connection that `DeviceRouter` sent to this object. */
  accept(request: Request): Response {
    const url = new URL(request.url);
    const device = deviceFromQuery((name) => url.searchParams.get(name));
    const protocols = request.headers.get('sec-websocket-protocol')?.split(',') ?? [];
    if (request.headers.get('upgrade')?.toLowerCase() !== 'websocket') return new Response(null, { status: 426 });
    if (!device || !protocols.some((p) => p.trim() === 'coap')) return new Response(null, { status: 400 });
    const { 0: client, 1: server } = new (globalThis as any).WebSocketPair();
    const id = crypto.randomUUID();
    this.#state.acceptWebSocket(server, [id]);
    this.#attach(server, { id, ...device, since: Date.now(), proved: false });
    this.#limit(false);
    server.send(socketHello());
    return new Response(null, {
      status: 101,
      headers: { 'sec-websocket-protocol': 'coap' },
      webSocket: client,
    } as ResponseInit);
  }

  async message(app: SecureApp, ws: any, data: string | ArrayBuffer): Promise<void> {
    const a = ws.deserializeAttachment() as Attachment | null;
    if (!a) return;
    if (typeof data === 'string') return ws.close(1003, 'binary messages only');
    const { reply, close, proved } = await answerSocket(app, a, a.id, new Uint8Array(data));
    if (ws.readyState !== OPEN) return;
    if (proved && !a.proved) {
      this.#attach(ws, { ...a, proved: true });
      this.#limit(true);
    }
    if (reply) ws.send(reply);
    if (close) ws.close(1000);
  }

  async closed(app: SecureApp, ws: any): Promise<void> {
    const a = ws.deserializeAttachment() as Attachment | null;
    if (a) await socketClosed(app, a, a.id);
  }

  /** Ends all connections, for example after `SecureApp.revoke`. */
  closeAll(): void {
    for (const ws of this.#state.getWebSockets()) ws.close(1008);
  }

  #attach(ws: any, a: Attachment): void {
    ws.serializeAttachment(a);
  }

  /** Closes the oldest ones. Strangers never close a connection that proved its keys. */
  #limit(proved: boolean): void {
    const open = this.#state
      .getWebSockets()
      .filter((ws) => ws.readyState === OPEN)
      .map((ws) => ({ ws, a: ws.deserializeAttachment() as (Attachment & SocketDevice) | null }))
      .filter(({ a }) => a?.proved === proved)
      .sort((x, y) => x.a!.since - y.a!.since);
    for (const { ws } of open.slice(0, Math.max(0, open.length - MAX_CONNECTIONS))) ws.close(1008, 'too many connections');
  }
}
