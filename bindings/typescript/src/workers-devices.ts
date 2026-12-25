import { CoapApp, CoapResponse, type RawRequest } from './app.js';
import { senderOf, type PlainResponse } from './secure.js';
import { deviceFromQuery, deviceName, type SocketDevice } from './sockets.js';

interface Namespace {
  idFromName(name: string): any;
  get(id: any): any;
}

export interface DeviceRouterOptions {
  /** The Durable Object namespace. Its class needs a method `answer(raw)`, see `SecureApp.answer`. */
  namespace: () => Namespace;
  /**
   * Anybody can send any ID, and each new object costs money. So say here which devices exist. This
   * runs before the object is called.
   */
  isKnown: (kid: Uint8Array, kidContext?: Uint8Array) => boolean | Promise<boolean>;
  /**
   * Sends WebSockets with `?kid=<hex>` in the address to the object of the device. Its class needs
   * the methods of `DeviceSockets`. These devices need no token, because their messages are
   * encrypted. Without the `kid`, a WebSocket works like HTTP: with the token, and without Observe.
   */
  sockets?: boolean;
  /** As in `CoapAppOptions`, for callers over HTTP. */
  token?: string | ((env: any) => string | undefined);
}

/**
 * Sends each encrypted request to the Durable Object of its device. The object is selected by the
 * OSCORE key ID, so a new address, a new flow or a different data center changes nothing.
 *
 * Use it with `serveUdpFlow` for UDP, and as `fetch` for HTTP. The Worker does the work that needs no
 * memory of the device: it drops bad packets, repeats answers and checks the address of the sender.
 */
export class DeviceRouter extends CoapApp {
  override readonly encrypted: boolean = true;
  readonly #options: DeviceRouterOptions;

  constructor(options: DeviceRouterOptions) {
    super({ recognize: [9], discovery: false, ...(options.token === undefined ? {} : { token: options.token }) });
    this.#options = options;
  }

  override async dispatch(raw: RawRequest): Promise<CoapResponse> {
    const sender = senderOf(raw);
    if (!sender || !(await this.#options.isKnown(sender.kid, sender.kidContext))) {
      return new CoapResponse('Security context not found', { code: '4.01' });
    }
    const r = (await this.#object(sender).answer(raw)) as PlainResponse;
    const code = `${r.code >> 5}.${String(r.code & 31).padStart(2, '0')}`;
    return new CoapResponse(r.payload, { code, options: r.options });
  }

  #object(device: SocketDevice): any {
    const namespace = this.#options.namespace();
    return namespace.get(namespace.idFromName(deviceName(device)));
  }

  protected override async upgrade(request: Request, allowed: boolean): Promise<Response> {
    const { searchParams } = new URL(request.url);
    if (!this.#options.sockets || !searchParams.has('kid')) return super.upgrade(request, allowed);
    const device = deviceFromQuery((name) => searchParams.get(name));
    if (!device || !(await this.#options.isKnown(device.kid, device.kidContext))) {
      return new Response(null, { status: 401 });
    }
    return this.#object(device).fetch(request);
  }
}
