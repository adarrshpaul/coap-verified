import * as core from '#wasm';
import type { CoapApp, RawRequest } from './app.js';
import { parseCode } from './message.js';

interface Datagram {
  peer: string;
  bytes: Uint8Array;
}
type Numbered = RawRequest & { id: number };

/** The rules of a CoAP server, without a socket. */
export class Engine {
  readonly #app: CoapApp;
  readonly #send: (peer: string, bytes: Uint8Array) => void;
  readonly #endpoint: core.UdpEndpoint;
  #timer: ReturnType<typeof setTimeout> | undefined;
  #closed = false;
  readonly #running = new Set<Promise<void>>();
  /** Requests so far, without repetitions. */
  requests = 0;

  constructor(
    app: CoapApp,
    send: (peer: string, bytes: Uint8Array) => void,
    options: { maxBody?: number | undefined; verifyAddresses?: boolean | undefined },
  ) {
    const { maxBody = 1024 * 1024, verifyAddresses = true } = options;
    const secret = crypto.getRandomValues(new Uint8Array(16));
    this.#app = app;
    this.#send = send;
    this.#endpoint = new core.UdpEndpoint(secret, app.recognize, maxBody, verifyAddresses);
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
      const work = this.#run(event).catch((error) => console.error('CoAP reply failed', error));
      this.#running.add(work);
      work.finally(() => this.#running.delete(work));
    }
    this.#schedule();
  }

  async notify(path: string): Promise<void> {
    if (this.#closed) return;
    const wanted = JSON.stringify(path.split('/').filter(Boolean));
    const open = this.#endpoint.observers() as Numbered[];
    const changed = open.filter((raw) => JSON.stringify(raw.path) === wanted);
    await Promise.all(
      changed.map(async (raw) => {
        const r = await this.#app.dispatch(raw, undefined, true);
        if (this.#closed) return;
        this.#sendOne(this.#endpoint.notify(raw.id, parseCode(r.code), r.options, r.payload, now()));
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
    clearTimeout(this.#timer);
    this.#endpoint.free();
    return true;
  }

  async #run(raw: Numbered): Promise<void> {
    const r = await this.#app.dispatch(raw, undefined, true);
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

const now = () => Math.floor(performance.now());
