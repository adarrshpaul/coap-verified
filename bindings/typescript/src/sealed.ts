import { CoapApp, CoapResponse, type Host, type Observed, type RawRequest, type Sender } from './app.js';
import { parseCode, type Option } from './message.js';

export const OSCORE = 9;
const OBSERVE = 6;

export interface PlainMessage {
  code: number;
  options: Option[];
  payload: Uint8Array;
}

export const toCoap = (r: PlainMessage): CoapResponse =>
  new CoapResponse(r.payload, {
    code: `${r.code >> 5}.${String(r.code & 31).padStart(2, '0')}`,
    options: r.options,
  });

export const toPlain = (r: CoapResponse): PlainMessage => ({
  code: parseCode(r.code),
  options: r.options,
  payload: r.payload,
});

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

/** One request that is open: `forget` ends it. */
export interface Opened {
  request: RawRequest;
  /** Who the client is. */
  client: string;
  /** `undefined`: the client has no keys any more. */
  seal(r: PlainMessage): PlainMessage | undefined;
  forget(): void;
}

interface Watch {
  opened: Opened;
  from: Sender;
  /** What the server calls this observation. Before it has one, the observation can only be new. */
  outside?: Observed;
  since: number;
}

/** Encryption around an app, with the keys in the memory of this process. */
export abstract class SealedApp extends CoapApp {
  override readonly encrypted: boolean = true;
  readonly #app: CoapApp;
  readonly #watches = new Map<string, Watch>();
  readonly #byRequest = new WeakMap<RawRequest, Watch>();
  #lookAt = 64;

  constructor(app: CoapApp) {
    super({ recognize: [OSCORE], discovery: false });
    this.#app = app;
  }

  /** The options that the handlers of the app inside process. */
  protected get inside(): Uint16Array {
    return this.#app.recognize;
  }

  protected abstract open(raw: RawRequest): Promise<Opened | { response: PlainMessage }>;

  override async dispatch(
    raw: RawRequest,
    _identity?: string,
    canObserve = false,
    _id?: string,
    from?: Sender,
  ): Promise<CoapResponse> {
    const opened = await this.open(raw);
    if ('response' in opened) return toCoap(opened.response);
    let keep = false;
    try {
      const watch = canObserve && from !== undefined && raw.token !== undefined;
      const r = await this.#app.dispatch(opened.request, opened.client, watch, undefined, from);
      const sealed = opened.seal(toPlain(r));
      if (!sealed) return new CoapResponse(null, { code: '4.01' });
      const wanted = opened.request.options.some(([n, v]) => n === OBSERVE && v.every((b) => b === 0));
      if (watch && wanted && r.options.some(([n]) => n === OBSERVE)) {
        const key = keyOf(from, raw);
        this.#watches.get(key)?.opened.forget();
        const added = { opened, from, since: Date.now() };
        this.#watches.set(key, added);
        this.#byRequest.set(opened.request, added);
        keep = true;
        // Without this, those that ended stay. Not each time: that is slow with many.
        if (this.#watches.size > this.#lookAt) {
          for (const host of this.hosts) this.#open(host);
          this.#lookAt = Math.max(64, 2 * this.#watches.size);
        }
      }
      return toCoap(sealed);
    } finally {
      if (!keep) opened.forget();
    }
  }

  /** The app inside sees its own requests, and this class encrypts what it sends. */
  override attach(host: Host): () => void {
    const leave = super.attach(host);
    const inner = this.#app.attach({
      observers: () => this.#open(host).map(([, w]) => observed(w)),
      send: (to, r) => {
        // No search through all: that takes the square of the time for a message to each observer.
        const watch = this.#byRequest.get(to.raw);
        if (watch?.outside && this.#watches.get(keyOf(watch.from, watch.outside.raw)) === watch)
          host.send(watch.outside, this.#seal(watch, r));
      },
    });
    return () => {
      inner();
      leave();
    };
  }

  override async changed(to: Observed, path: string[]): Promise<CoapResponse | undefined> {
    const key = keyOf(to.from, to.raw);
    const watch = this.#watches.get(key);
    if (!watch) return undefined;
    const r = await this.#app.changed(observed(watch), path);
    // The client can have ended it in the meantime. Then its keys are gone.
    return r && this.#watches.get(key) === watch ? this.#seal(watch, r) : undefined;
  }

  /** Sends the state again to each observer. The end of its keys ends the observation. */
  protected async refresh(): Promise<void> {
    for (const host of this.hosts) {
      for (const [to, watch] of this.#open(host)) {
        const { raw, identity, from } = observed(watch);
        const r = await this.#app.dispatch(raw, identity, true, undefined, from);
        if (this.#watches.get(keyOf(to.from, to.raw)) === watch) host.send(to, this.#seal(watch, r));
      }
    }
  }

  #seal(watch: Watch, r: CoapResponse): CoapResponse {
    const sealed = watch.opened.seal(toPlain(r));
    return sealed ? toCoap(sealed) : new CoapResponse(null, { code: '4.01' });
  }

  /** The open observations. Forgets those that the server does not have any more. */
  #open(host: Host): [Observed, Watch][] {
    const open: [Observed, Watch][] = [];
    const there = new Set<string>();
    for (const to of host.observers()) {
      const key = keyOf(to.from, to.raw);
      there.add(key);
      const watch = this.#watches.get(key);
      if (watch) {
        watch.outside = to;
        open.push([to, watch]);
      }
    }
    // With two servers for one app, only the last look at both can say that one is gone.
    if (this.hosts.size > 1) for (const h of this.hosts) for (const to of h.observers()) there.add(keyOf(to.from, to.raw));
    for (const [key, watch] of this.#watches) {
      if (!there.has(key) && (watch.outside || Date.now() - watch.since > 10_000)) {
        this.#watches.delete(key);
        watch.opened.forget();
      }
    }
    return open;
  }
}

const observed = (w: Watch): Observed => ({ raw: w.opened.request, from: w.from, identity: w.opened.client });
const keyOf = (from: Sender, raw: RawRequest) => `${from.session ?? `${from.port} ${from.address}`} ${hex(raw.token ?? new Uint8Array())}`;
