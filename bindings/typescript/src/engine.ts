import * as core from '#wasm';
import type { CoapApp, CoapResponse, Observed, RawRequest, Sender } from './app.js';
import { parseCode } from './message.js';

interface Datagram {
  peer: string;
  bytes: Uint8Array;
}
type Numbered = RawRequest & { id: number; peer: string };

/** The sender of a datagram, from the text that the server uses for it. */
export type ToSender = (peer: string) => Sender;
export type ToIdentity = (peer: string) => string | undefined;

/** The rules of a CoAP server, without a socket. */
export class Engine {
  readonly #app: CoapApp;
  readonly #send: (peer: string, bytes: Uint8Array) => void;
  readonly #endpoint: core.UdpEndpoint;
  #timer: ReturnType<typeof setTimeout> | undefined;
  readonly #from: ToSender | undefined;
  readonly #identity: ToIdentity;
  readonly #leave: () => void;
  #closed = false;
  readonly #running = new Set<Promise<void>>();
  /** Requests so far, without repetitions. */
  requests = 0;

  constructor(
    app: CoapApp,
    send: (peer: string, bytes: Uint8Array) => void,
    options: { maxBody?: number | undefined; verifyAddresses?: boolean | undefined },
    /** Without it, the app cannot send notifications by itself. */
    from?: ToSender,
    /** The name of a device that proved who it is. */
    identity: ToIdentity = () => undefined,
  ) {
    const { maxBody = 1024 * 1024, verifyAddresses = true } = options;
    const secret = crypto.getRandomValues(new Uint8Array(16));
    this.#app = app;
    this.#send = send;
    this.#endpoint = new core.UdpEndpoint(secret, app.recognize, maxBody, verifyAddresses);
    this.#from = from;
    this.#identity = identity;
    this.#leave = app.attach({
      observers: () => this.#observers(),
      send: (to, r) => {
        if (this.#closed) return;
        this.#notify((to.raw as Numbered).id, r);
        this.#schedule();
      },
    });
  }

  #observers(): Observed[] {
    const from = this.#from;
    if (this.#closed || !from) return [];
    return (this.#endpoint.observers() as Numbered[]).map((raw) => {
      const identity = this.#identity(raw.peer);
      return { raw, from: from(raw.peer), ...(identity !== undefined && { identity }) };
    });
  }

  #notify(id: number, r: CoapResponse): void {
    this.#sendOne(this.#endpoint.notify(id, parseCode(r.code), r.options, r.payload, now()));
  }

  /** The peer proved its address with a DTLS handshake. */
  trust(peer: string): void {
    if (!this.#closed) this.#endpoint.trust(peer, now());
  }

  /** The peer has a new address. */
  distrust(peer: string): void {
    if (!this.#closed) this.#endpoint.distrust(peer);
  }

  /** The peer is gone. */
  endPeer(peer: string): void {
    if (!this.#closed) this.#endpoint.end_peer(peer);
  }

  /** One datagram. An empty one is legal in UDP, and has no meaning in CoAP. */
  receive(peer: string, bytes: Uint8Array): void {
    if (this.#closed) return;
    const event = this.#endpoint.receive(peer, bytes, now()) as
      | Numbered
      | { kind: 'reply'; bytes: Uint8Array }
      | { kind: 'ignore' };
    if (event.kind === 'reply') this.#send(peer, event.bytes);
    if (event.kind === 'request') {
      this.requests++;
      const work = this.#run({ ...event, peer }, this.#from?.(peer)).catch((error) => console.error('CoAP reply failed', error));
      this.#running.add(work);
      work.finally(() => this.#running.delete(work));
    }
    this.#schedule();
  }

  async notify(path: string): Promise<void> {
    if (this.#closed) return;
    const wanted = path.split('/').filter(Boolean);
    await Promise.all(
      this.#observers().map(async (to) => {
        const r = await this.#app.changed(to, wanted);
        if (r && !this.#closed) this.#notify((to.raw as Numbered).id, r);
      }),
    );
    this.#schedule();
  }

  /** Waits for the handlers that run now. */
  async idle(): Promise<void> {
    await Promise.all(this.#running);
  }

  close(): boolean {
    if (this.#closed) return false;
    this.#closed = true;
    this.#leave();
    clearTimeout(this.#timer);
    this.#endpoint.free();
    return true;
  }

  async #run(raw: Numbered, from?: Sender): Promise<void> {
    const r = await this.#app.dispatch(raw, this.#identity(raw.peer), true, undefined, from);
    if (this.#closed) return;
    this.#sendOne(this.#endpoint.complete(raw.id, parseCode(r.code), r.options, r.payload, now()));
    this.#schedule();
  }

  #sendOne(sent: Datagram | undefined): void {
    if (sent) this.#send(sent.peer, sent.bytes);
  }

  #schedule(): void {
    clearTimeout(this.#timer);
    // A handler can close the server.
    if (this.#closed) return;
    const at = this.#endpoint.next_deadline();
    if (at === undefined) return;
    this.#timer = setTimeout(() => {
      for (const sent of this.#endpoint.poll(now()) as Datagram[]) this.#sendOne(sent);
      this.#schedule();
    }, Math.max(at - now(), 1));
  }
}

/** Milliseconds of a clock that never goes back. */
export const now = () => Math.floor(performance.now());
