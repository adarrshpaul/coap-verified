import * as core from '#wasm';
import { CoapResponse, type CoapApp, type Observed, type RawRequest, type Sender } from './app.js';
import { parseCode } from './message.js';

interface Datagram {
  peer: string;
  bytes: Uint8Array;
}
const OBSERVE = 6;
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
  /** The paths that changed while a request to observe has no answer yet. */
  readonly #starting = new Set<string[][]>();
  /** For each `notify` that runs: the observers that already have a newer state. */
  readonly #notifying = new Set<Set<number>>();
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
    for (const missed of this.#starting) missed.push(wanted);
    await this.#tell(this.#observers(), wanted);
  }

  /** A handler can be slow. So an older `notify` must not send its state after a newer one. */
  async #tell(observers: Observed[], path: string[]): Promise<void> {
    const older = [...this.#notifying];
    const done = new Set<number>();
    this.#notifying.add(done);
    try {
      const all = await Promise.allSettled(
        observers.map(async (to) => {
          const r = await this.#app.changed(to, path);
          const { id } = to.raw as Numbered;
          if (!r || this.#closed || done.has(id)) return;
          for (const ids of older) ids.add(id);
          this.#notify(id, r);
          this.#schedule();
        }),
      );
      // An error of one observer, for example of its store, must not stop the others.
      const failed = all.find((r) => r.status === 'rejected');
      if (failed) throw failed.reason;
    } finally {
      this.#notifying.delete(done);
    }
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
    const missed: string[][] = [];
    if (raw.options.some(([n]) => n === OBSERVE)) this.#starting.add(missed);
    let r: CoapResponse;
    try {
      r = await this.#app.dispatch(raw, this.#identity(raw.peer), true, undefined, from);
    } catch (error) {
      // For example a store that does not answer. A request without an answer keeps its place for 4 minutes.
      console.error('CoAP request failed', error);
      r = new CoapResponse(null, { code: '5.00' });
    } finally {
      this.#starting.delete(missed);
    }
    if (this.#closed) return;
    this.#sendOne(this.#endpoint.complete(raw.id, parseCode(r.code), r.options, r.payload, now()));
    this.#schedule();
    if (missed.length === 0) return;
    // The answer can have the state before the change.
    const token = String(raw.token);
    const started = this.#observers().filter((to) => (to.raw as Numbered).peer === raw.peer && String(to.raw.token) === token);
    await Promise.all(missed.map((path) => this.#tell(started, path)));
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
    }, delay(at));
  }
}

/** Milliseconds of a clock that never goes back. */
export const now = () => Math.floor(performance.now());

/** For `setTimeout`, which runs at once if the time is more than 2^31 - 1. */
export const delay = (at: number) => Math.min(Math.max(at - now(), 1), 2 ** 31 - 1);
