import type { PlainResponse, SecureApp } from './secure.js';
import {
  answerSocket,
  deviceFromName,
  deviceFromQuery,
  deviceName,
  type SocketDevice,
  socketClosed,
  socketHello,
  socketNotification,
} from './sockets.js';

export interface WebPubSubOptions {
  /** The access keys of the Web PubSub resource. They sign each event. */
  accessKeys: () => (string | undefined)[];
  /** Says which devices exist, before a connection is accepted. */
  isKnown: (kid: Uint8Array, kidContext?: Uint8Array) => boolean | Promise<boolean>;
  /**
   * Sends bytes to a connection: `WebPubSubServiceClient.sendToConnection` with the content type
   * `application/octet-stream`. Return `false` if the connection does not exist (404).
   */
  send: (connectionId: string, message: Uint8Array) => Promise<boolean>;
}

interface EventRequest {
  method: string;
  headers: { get(name: string): string | null };
  arrayBuffer(): Promise<ArrayBuffer>;
}

interface EventResponse {
  status: number;
  headers?: Record<string, string>;
  body?: string | Uint8Array;
}

/**
 * CoAP over WebSockets with Azure Web PubSub and Azure Functions. Web PubSub holds the connections
 * and calls the function for each message, so the function can send notifications at any time.
 *
 * Set the event handler of the hub to the URL of the function, with all user events and the system
 * events `connect`, `connected` and `disconnected`. The device connects to
 * `wss://<name>.webpubsub.azure.com/client/hubs/<hub>?kid=<hex>` with the subprotocol `coap`.
 *
 * Tested with events that follow the documentation, not yet with the real service.
 */
export class WebPubSubDevices {
  readonly #options: WebPubSubOptions;

  constructor(options: WebPubSubOptions) {
    this.#options = options;
  }

  readonly push = (target: string, r: PlainResponse): Promise<boolean> => {
    const { connection, message } = socketNotification(target, r);
    return this.#options.send(connection, message);
  };

  /** The body of the HTTP function. `app` needs `push` of this object. */
  async handle(app: SecureApp, request: EventRequest): Promise<EventResponse> {
    const header = (name: string) => request.headers.get(name) ?? '';
    if (request.method === 'OPTIONS') {
      // Web PubSub asks if it may send events here. Each event is signed, so any origin can ask.
      return { status: 200, headers: { 'WebHook-Allowed-Origin': '*' } };
    }
    const connection = header('ce-connectionid');
    if (request.method !== 'POST' || !connection) return { status: 400 };
    if (!(await this.#signed(connection, header('ce-signature')))) return { status: 401 };
    const type = header('ce-type');
    if (type === 'azure.webpubsub.sys.connect') return this.#connect(request);
    // We gave this name in `connect`, and the service repeats it.
    const device = deviceFromName(header('ce-userid'));
    if (!device) return { status: 400 };
    if (type === 'azure.webpubsub.sys.connected') {
      await this.#options.send(connection, socketHello());
      return { status: 204 };
    }
    if (type === 'azure.webpubsub.sys.disconnected') {
      await socketClosed(app, device, connection);
      return { status: 204 };
    }
    if (type !== 'azure.webpubsub.user.message') return { status: 204 };
    // An error status closes the connection.
    if (!header('content-type').startsWith('application/octet-stream')) return { status: 400 };
    const { reply, close } = await answerSocket(app, device, connection, new Uint8Array(await request.arrayBuffer()));
    if (reply) return { status: 200, headers: { 'content-type': 'application/octet-stream' }, body: reply };
    return { status: close ? 400 : 204 };
  }

  async #connect(request: EventRequest): Promise<EventResponse> {
    let body: { query?: Record<string, string[]>; subprotocols?: string[] };
    try {
      body = JSON.parse(new TextDecoder().decode(await request.arrayBuffer()));
    } catch {
      return { status: 400 };
    }
    const device: SocketDevice | undefined = deviceFromQuery((name) => {
      const values = body.query && Object.hasOwn(body.query, name) ? body.query[name] : undefined;
      return Array.isArray(values) && typeof values[0] === 'string' ? values[0] : undefined;
    });
    if (!device || !Array.isArray(body.subprotocols) || !body.subprotocols.includes('coap')) return { status: 400 };
    if (!(await this.#options.isKnown(device.kid, device.kidContext))) return { status: 401 };
    return {
      status: 200,
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ userId: deviceName(device), subprotocol: 'coap' }),
    };
  }

  async #signed(connection: string, signature: string): Promise<boolean> {
    const encoder = new TextEncoder();
    const given = signature.split(',').map((s) => s.trim());
    for (const key of this.#options.accessKeys()) {
      // An empty key would accept a signature that anybody can make.
      if (!key) continue;
      const algorithm = { name: 'HMAC', hash: 'SHA-256' };
      const secret = await crypto.subtle.importKey('raw', encoder.encode(key), algorithm, false, ['verify']);
      for (const s of given) {
        const digits = /^sha256=([0-9a-f]{64})$/i.exec(s)?.[1];
        if (!digits) continue;
        const mac = Uint8Array.from(digits.match(/../g)!, (x) => parseInt(x, 16));
        if (await crypto.subtle.verify('HMAC', secret, mac, encoder.encode(connection))) return true;
      }
    }
    return false;
  }
}
