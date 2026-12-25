import * as core from '#wasm';
import { CoapApp, CoapResponse, type RawRequest } from './app.js';
import { parseCode, type Option } from './message.js';

const OSCORE = 9;

/** The OSCORE keys of one device (RFC 8613). */
export interface DeviceKeys {
  /** The device name that your handlers see as `request.identity`. */
  name: string;
  /** 16 random bytes or more, different for each device. Not a password. */
  masterSecret: Uint8Array;
  masterSalt?: Uint8Array;
  /** The ID of this server, up to 7 bytes. Must differ from the `kid`. Default: the byte 0x53. */
  serverId?: Uint8Array;
}

/**
 * One record for each device, shared by all servers. A record is less than 10 KB.
 *
 * Everything depends on `save`: it must replace the record in one step, and only if the version is
 * still the one that `load` gave. Never use a store with old (eventually consistent) reads only.
 */
export interface SharedStore {
  load(key: string): Promise<{ data: string; version: unknown } | undefined>;
  /** `version` is `undefined` for a new record. Returns `false` if a different server was first. */
  save(key: string, data: string, version: unknown): Promise<boolean>;
}

export interface SecureOptions {
  /**
   * Finds the keys for an ID. Anybody can send any ID, so return `undefined` for each unknown one.
   * It runs for each request: a device that you remove here is refused at its next request.
   */
  keys: (kid: Uint8Array, kidContext?: Uint8Array) => DeviceKeys | undefined | Promise<DeviceKeys | undefined>;
  store: SharedStore;
  /** As in `CoapAppOptions`, for callers over HTTP. */
  token?: string | ((env: any) => string | undefined);
  /** How long a repeated request waits for the first one, which can run on a different server. */
  waitMs?: number;
}

/** Code, options and payload. A plain object, so it can go through a remote call. */
export interface PlainResponse {
  code: number;
  options: Option[];
  payload: Uint8Array;
}

interface StoredRecord {
  /** Sequence numbers, see `State` in the Rust core. */
  state?: string;
  /**
   * The last requests. Without `answer`: a server runs it now, or stopped while it ran. `by` is a
   * random name of the write that added it.
   */
  requests: { id: string; by?: string; answer?: { code: number; options: [number, string][]; payload: string } }[];
  removed?: true;
}

const KEEP = 4;

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const bytes = (s: string) => Uint8Array.from(s.match(/../g) ?? [], (x) => parseInt(x, 16));
const text = (code: number) => `${code >> 5}.${String(code & 31).padStart(2, '0')}`;
const sleep = (ms: number) => new Promise((done) => setTimeout(done, ms));
const plain = (r: PlainResponse) => new CoapResponse(r.payload, { code: text(r.code), options: r.options });

function packed(r: PlainResponse): NonNullable<StoredRecord['requests'][0]['answer']> {
  return { code: r.code, options: r.options.map(([n, v]) => [n, hex(v)]), payload: hex(r.payload) };
}

function unpacked(a: ReturnType<typeof packed>): PlainResponse {
  return { code: a.code, options: a.options.map(([n, v]) => [n, bytes(v)]), payload: bytes(a.payload) };
}

/** Reads the device ID of an encrypted request. */
export function senderOf(raw: RawRequest): { kid: Uint8Array; kidContext?: Uint8Array } | undefined {
  const option = raw.options.find(([n]) => n === OSCORE);
  if (!option) return undefined;
  return core.route(core.encode(0, 2, 0, new Uint8Array(), [option], new Uint8Array()), 0);
}

/**
 * End-to-end encryption for an app that runs on many servers or functions.
 *
 * The encryption goes from the device to your handler, so the gateway and the network see no data.
 * Any instance can answer any request, from any address of the device. Each command runs at most one
 * time, also if it arrives at two instances. That costs two writes to `store` for each request.
 *
 * If an instance stops while a handler runs, nobody knows how far it came. The device then gets
 * 5.03 and the command does not run again. Let your handler use `request.id` as an idempotency key
 * for the systems that it calls.
 *
 * Not included: Observe, uploads with Block1 inside the encryption, Group OSCORE.
 */
export class SecureApp extends CoapApp {
  override readonly encrypted: boolean = true;
  readonly #app: CoapApp;
  readonly #options: SecureOptions;

  constructor(app: CoapApp, options: SecureOptions) {
    super({ recognize: [OSCORE], discovery: false, ...(options.token === undefined ? {} : { token: options.token }) });
    this.#app = app;
    this.#options = options;
  }

  override async dispatch(raw: RawRequest): Promise<CoapResponse> {
    return plain(await this.answer(raw));
  }

  /** Answers one encrypted request. */
  async answer(raw: RawRequest): Promise<PlainResponse> {
    const refuse = (code: number, message: string): PlainResponse => ({
      code,
      options: [[14, new Uint8Array()]],
      payload: new TextEncoder().encode(message),
    });
    const sender = senderOf(raw);
    if (!sender) return refuse(0x81, 'use OSCORE');
    const device = await this.#options.keys(sender.kid, sender.kidContext);
    if (!device) return refuse(0x81, 'Security context not found');
    const key = await recordKey(sender, device);
    const id = requestId(raw);
    const { store, waitMs = 10_000 } = this.#options;
    const keys = new core.OscoreKeys(
      device.masterSecret,
      device.masterSalt ?? new Uint8Array(),
      device.serverId ?? Uint8Array.of(0x53),
      sender.kid,
      sender.kidContext,
    );
    try {
      const end = Date.now() + waitMs;
      for (let pause = 5; ; pause = Math.min(pause * 2, 250)) {
        const stored = await store.load(key);
        const record: StoredRecord = stored ? JSON.parse(stored.data) : { requests: [] };
        if (record.removed) return refuse(0x81, 'Security context not found');
        const known = record.requests.find((r) => r.id === id);
        if (known?.answer) return unpacked(known.answer);
        if (!known) {
          const state = record.state === undefined ? undefined : bytes(record.state);
          const claim = keys.open(state, raw.method, raw.options, raw.payload, this.#app.recognize) as {
            save?: Uint8Array;
            request?: RawRequest;
            binding?: core.OscoreBinding;
            refusal?: PlainResponse;
          };
          if (!claim.save) return claim.refusal!;
          try {
            const by = crypto.randomUUID();
            const requests = [...record.requests, { id, by }].slice(-KEEP);
            const next: StoredRecord = { state: hex(claim.save), requests };
            if (await this.#claimed(key, next, stored?.version, id, by)) {
              if (claim.refusal) return await this.#keep(key, id, claim.refusal);
              // From here, no other server can run this request.
              const r = await this.#app.dispatch(claim.request!, device.name, false, id);
              const sealed = keys.seal(claim.binding!, parseCode(r.code), r.options, r.payload) as PlainResponse;
              return await this.#keep(key, id, sealed);
            }
          } finally {
            claim.binding?.free();
          }
        }
        if (Date.now() > end) return refuse(0xa3, known ? 'the result is not known' : 'too many requests');
        // Different pauses, so that two servers do not meet again and again.
        await sleep(pause * (0.5 + Math.random()));
      }
    } finally {
      keys.free();
    }
  }

  /**
   * Saves a claim and says if this write is the one in the store. If the reply to a write is lost,
   * the libraries of the clouds write again, and the store then reports a conflict with our own
   * first write. Only `by` shows that. Never use a claim if this gives `false` or throws.
   */
  async #claimed(key: string, next: StoredRecord, version: unknown, id: string, by: string): Promise<boolean> {
    const { store } = this.#options;
    const saved = await store.save(key, JSON.stringify(next), version).then(
      (ok) => ({ ok }),
      (error: unknown) => ({ ok: false, error }),
    );
    if (saved.ok) return true;
    const now = await store.load(key);
    const record: StoredRecord | undefined = now && JSON.parse(now.data);
    if (record?.requests.some((r) => r.id === id && r.by === by)) return true;
    if ('error' in saved) throw saved.error;
    return false;
  }

  /** Keeps the answer for a repeated request. The answer also goes out if this fails. */
  async #keep(key: string, id: string, answer: PlainResponse): Promise<PlainResponse> {
    try {
      await change(this.#options.store, key, (record) => {
        const entry = record?.requests.find((r) => r.id === id);
        if (!record || !entry) return undefined;
        entry.answer = packed(answer);
        return record;
      });
    } catch (error) {
      console.error('CoAP answer not stored', error);
    }
    return answer;
  }

  /**
   * Refuses a device from now on, also on servers that have its keys in memory or that are in the
   * middle of a request that they did not start yet. New keys make a new record.
   */
  async revoke(kid: Uint8Array, kidContext?: Uint8Array): Promise<void> {
    const device = await this.#options.keys(kid, kidContext);
    if (!device) return;
    const key = await recordKey(kidContext ? { kid, kidContext } : { kid }, device);
    await change(this.#options.store, key, () => ({ requests: [], removed: true }));
  }
}

async function change(
  store: SharedStore,
  key: string,
  edit: (record: StoredRecord | undefined) => StoredRecord | undefined,
): Promise<void> {
  for (let i = 0; i < 20; i++) {
    const stored = await store.load(key);
    const next = edit(stored && JSON.parse(stored.data));
    if (!next || (await store.save(key, JSON.stringify(next), stored?.version))) return;
    await sleep(Math.random() * 20 * (i + 1));
  }
  throw new Error('the record changes too often');
}

/** New keys for the same ID must not continue with the old numbers. */
async function recordKey(sender: { kid: Uint8Array; kidContext?: Uint8Array }, device: DeviceKeys): Promise<string> {
  const salt = device.masterSalt ?? new Uint8Array();
  const input = Uint8Array.of(...device.masterSecret, 0, ...salt);
  const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', input));
  const context = sender.kidContext ? hex(sender.kidContext) : 'none';
  return `coap-${context}-${hex(sender.kid)}-${hex(hash.slice(0, 8))}`;
}

/** The OSCORE option has the sequence number, and the end of the payload is the tag. */
function requestId(raw: RawRequest): string {
  const option = raw.options.find(([n]) => n === OSCORE)![1];
  return `${hex(option)}-${hex(raw.payload.slice(-8))}`;
}
