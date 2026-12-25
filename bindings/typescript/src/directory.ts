import { networkInterfaces } from 'node:os';
import { isIPv6 } from 'node:net';
import { CoapApp, CoapResponse, type CoapAppOptions, type Host, type RawRequest, type Sender } from './app.js';
import { CoapClient, connect } from './client.js';
import { now } from './engine.js';
import { parseCode, uint } from './message.js';
import { toCoap, toPlain } from './sealed.js';
import { call, Handle, random, toCore } from './values.js';

const OBSERVE = 6;

export interface DirectoryOptions extends CoapAppOptions {
  /** Default 10,000. */
  maxRegistrations?: number;
  /** For one owner. Default 100. */
  maxPerOwner?: number;
  /** For all registrations together. Default 16 MiB. */
  maxBytes?: number;
  /** How long an ended registration stays reserved for its owner. Default 24 hours. */
  keepMs?: number;
  /**
   * A change needs a proof that the request is new, with an Echo option (RFC 9175). Default `true`.
   * Without encryption the proof protects nothing, and some clients do not have the option: then
   * use `false`.
   */
  fresh?: boolean;
  /**
   * Accept the simple registration (RFC 9176 section 5.1): the directory asks the sender for its
   * links. A request with a false address then registers a device that did not ask for it, so
   * permit it only in a network that you trust. Default `false`.
   */
  simple?: boolean;
}

/**
 * A resource directory (RFC 9176): devices register at `/rd`, and clients find them at
 * `/rd-lookup/ep` and `/rd-lookup/res`. Clients can observe a lookup. It is a `CoapApp`, so you can
 * add routes, and put `TokenApp` or `RenewApp` around it.
 *
 * Only the owner of a registration can change it: `request.identity`, or without encryption the IP
 * address, which protects against accidents only. All is in the memory of this process, so use it
 * for a server on UDP and not for cloud functions.
 */
export class ResourceDirectory extends CoapApp {
  readonly #directory: Handle;
  readonly #discovers: boolean;
  readonly #simple: boolean;
  #timer: ReturnType<typeof setTimeout> | undefined;
  #version = 0;
  #last = now();

  constructor(options: DirectoryOptions = {}) {
    const { authorize, discovery = true, token, recognize, simple = false, ...settings } = options;
    super({
      discovery,
      ...(authorize && { authorize }),
      ...(token !== undefined && { token }),
      ...(recognize && { recognize }),
    });
    this.#discovers = discovery;
    this.#simple = simple;
    this.#directory = new Handle('directory', toCore(settings), random(8));
    this.#version = this.#directory.call('version');
  }

  /** Registrations, with those that are over but still reserved. */
  get size(): number {
    return this.#directory.call('size');
  }

  override async dispatch(
    raw: RawRequest,
    identity?: string,
    canObserve = false,
    id?: string,
    from?: Sender,
  ): Promise<CoapResponse> {
    const [first, second] = raw.path;
    const core = first === '.well-known' && second === 'core' && raw.path.length === 2;
    const mine = first === 'rd' || first === 'rd-lookup' || (this.#simple && first === '.well-known' && second === 'rd');
    // The own routes, `authorize` and its errors are those of each app.
    const r = await super.dispatch(raw, identity, canObserve, id, from);
    if (core && this.#discovers && r.code === '2.05') {
      const links = [new TextDecoder().decode(r.payload), this.#directory.call('links')];
      return new CoapResponse(links.filter(Boolean).join(','), { contentFormat: 40 });
    }
    if (!mine || r.code !== '4.04') return r;
    if (!from) return new CoapResponse('the address of the sender is not known here', { code: '5.01' });
    return this.#handle(raw, identity, canObserve, from);
  }

  async #handle(raw: RawRequest, identity: string | undefined, canObserve: boolean, from: Sender) {
    const sender = senderFields(identity, from);
    const request = { method: raw.method, options: raw.options, payload: raw.payload };
    const answer = this.#directory.call('handle', request, ...sender, now());
    if (!answer) return new CoapResponse(null, { code: '4.04' });
    let r: CoapResponse;
    if (answer.fetch !== undefined) {
      let links: CoapResponse | undefined;
      try {
        links = await linksOf(from);
      } catch {
        // The device gets the error below.
      }
      if (links?.code === '2.05') {
        r = toCoap(this.#directory.call('finish', answer.fetch, ...sender, now(), links.payload));
      } else {
        this.#directory.call('forget', answer.fetch);
        r = new CoapResponse('no list of resources', { code: '5.02' });
      }
    } else {
      r = toCoap(answer.response);
    }
    this.#update();
    if (canObserve && raw.path[0] === 'rd-lookup' && r.code.startsWith('2')) {
      r.options.push([OBSERVE, uint(0)]);
    }
    return r;
  }

  override attach(host: Host): () => void {
    const leave = super.attach(host);
    this.#schedule();
    return () => {
      leave();
      if (this.hosts.size === 0) clearTimeout(this.#timer);
    };
  }

  /** Tells the observers if something changed or ended. */
  #update(): void {
    const time = now();
    const ended = this.#directory.call('poll', this.#last, time);
    this.#last = time;
    const version = this.#directory.call('version');
    if (ended || version !== this.#version) {
      this.#version = version;
      // First the answer to the request that changed it.
      setTimeout(() => this.#tell().catch((error) => console.error('CoAP notification failed', error)), 0);
    }
    this.#schedule();
  }

  async #tell(): Promise<void> {
    for (const host of this.hosts) {
      for (const to of host.observers()) {
        if (to.raw.path[0] !== 'rd-lookup') continue;
        host.send(to, await this.dispatch(to.raw, to.identity, true, undefined, to.from));
      }
    }
  }

  #schedule(): void {
    clearTimeout(this.#timer);
    const at: number | null = this.hosts.size ? this.#directory.call('deadline', now()) : null;
    if (at === null) return;
    this.#timer = setTimeout(() => this.#update(), Math.min(Math.max(at - now(), 1), 2 ** 31 - 1));
    this.#timer.unref();
  }
}

/** The owner, the address and the network of a sender. */
function senderFields(identity: string | undefined, { address, port }: Sender): [Uint8Array, string, number | null] {
  const [ip, zone] = address.split('%') as [string, string?];
  // Nobody can choose a name that looks like an address.
  const owner = new TextEncoder().encode(identity === undefined ? `ip ${ip}` : `id ${identity}`);
  const host = isIPv6(ip) ? `[${ip}]` : ip;
  const base = port === 5683 ? `coap://${host}` : `coap://${host}:${port}`;
  const found = zone && networkInterfaces()[zone]?.find((i) => i.family === 'IPv6' && i.scopeid);
  return [owner, base, (found && found.family === 'IPv6' && found.scopeid) || null];
}

/** Asks a device for its links, for the simple registration (RFC 9176 section 5.1). */
async function linksOf({ address, port }: Sender): Promise<CoapResponse> {
  const { createSocket } = await import('node:dgram');
  const socket = createSocket(isIPv6(address.split('%')[0]!) ? 'udp6' : 'udp4');
  await new Promise<void>((resolve, reject) => {
    socket.once('error', reject);
    socket.connect(port, address, () => {
      socket.off('error', reject);
      resolve();
    });
  });
  const client = new CoapClient(socket, [], { maxBody: 64 * 1024 });
  try {
    return await client.get('/.well-known/core', { accept: 40 });
  } finally {
    client.close();
  }
}

export interface RegisterOptions {
  /** Seconds. The class renews the registration before that. Default 3,600. */
  lifetime?: number;
  /** More query parameters, for example `et=lamp` or `base=coap://192.0.2.1`. */
  parameters?: string[];
}

/**
 * Keeps a device in a directory until you call `close`. `links` is a list as in
 * `/.well-known/core`, for example `</light>;rt="light"`.
 */
export class Registration {
  readonly #client: CoapClient;
  readonly #device: Handle;
  #timer: ReturnType<typeof setTimeout> | undefined;
  #waiting: (() => void)[] = [];
  #busy = false;
  #closed = false;

  constructor(client: CoapClient, name: string, links: string, options: RegisterOptions = {}) {
    this.#client = client;
    this.#device = new Handle('registrant', name, options.lifetime ?? 3600, links, options.parameters ?? []);
    void this.#run();
  }

  get registered(): boolean {
    return this.#device.call('registered');
  }

  /** Waits until the directory has the device. */
  async ready(): Promise<void> {
    while (!this.registered) {
      if (this.#closed) throw new Error('the registration is closed');
      await new Promise<void>((resolve) => this.#waiting.push(resolve));
    }
  }

  setLinks(links: string): void {
    this.#device.call('links', links);
    void this.#run();
  }

  /** Stops to renew. The registration ends after its lifetime. The client stays open. */
  close(): void {
    this.#closed = true;
    clearTimeout(this.#timer);
    this.#wake();
  }

  #wake(): void {
    for (const resolve of this.#waiting.splice(0)) resolve();
  }

  async #run(): Promise<void> {
    if (this.#busy) return;
    this.#busy = true;
    clearTimeout(this.#timer);
    try {
      for (let m; !this.#closed && (m = this.#device.call('request', now())); ) {
        try {
          const r = await this.#client.send(m);
          this.#device.call('response', toPlain(r), now());
        } catch {
          this.#device.call('failed', now());
        }
        this.#wake();
      }
    } finally {
      this.#busy = false;
    }
    const at: number | null = this.#closed ? null : this.#device.call('deadline');
    if (at === null) return;
    this.#timer = setTimeout(() => void this.#run(), Math.min(Math.max(at - now(), 1), 2 ** 31 - 1));
  }
}
