import * as core from '#wasm';
import { CoapApp, CoapResponse, type Observed, type RawRequest, type Sender } from './app.js';
import { parseCode, type Option } from './message.js';

const OSCORE = 9;
const OBSERVE = 6;
const ETAG = 4;
const PATH = 11;
const QUERY = 15;
const ACCEPT = 17;
const BLOCK2 = 23;
const BLOCK1 = 27;
const SIZE1 = 60;

/** The OSCORE keys of one device (RFC 8613). */
export interface DeviceKeys {
  /** The device name that your handlers see as `request.identity`. */
  name: string;
  /** 16 random bytes or more, different for each device. Not a password. */
  masterSecret: Uint8Array;
  masterSalt?: Uint8Array;
  /** The ID of this server, up to 7 bytes. Must differ from the `kid`. Default: the byte 0x53. */
  serverId?: Uint8Array;
  algorithm?: Algorithm;
}

/**
 * The encryption, with its name in the COSE registry. Both sides must have the same one, because the
 * messages do not say which it is. The default is AES-CCM-16-64-128: each OSCORE program has it. With
 * GCM and ChaCha20, an ID has at most 6 bytes.
 */
export type Algorithm =
  | 'AES-CCM-16-64-128'
  | 'AES-CCM-16-64-256'
  | 'AES-CCM-16-128-128'
  | 'AES-CCM-16-128-256'
  | 'A128GCM'
  | 'A256GCM'
  | 'ChaCha20/Poly1305';

/**
 * One record for each device, shared by all servers. A record is less than 20 KB. An upload in blocks
 * uses up to 128 more records of less than 3 KB, and large answers to commands up to 8 of less than
 * 20 KB. The next ones of the device write over them.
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
  /** Largest joined upload in bytes. Default 64 KiB. An upload has at most 128 blocks. */
  maxBody?: number;
  /**
   * Sends a notification to a device that observes a resource, see `SecureApp.notify`. `target` is
   * the value that `answer` got with the request. Return `false` if the connection is gone.
   * Clients of `serveUdp` can observe without it: call `notify` of the server.
   */
  push?: (target: string, notification: PlainResponse) => boolean | Promise<boolean>;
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
  /** The upload that is not complete. `id` is the request ID of its first block. */
  upload?: Upload;
  /** How many large answers there were. It says which place the next one gets. */
  large?: number;
  observers?: Observer[];
}

interface Upload {
  id: string;
  /** Two uploads with different paths, options or Request-Tag never mix (RFC 9175). */
  match: string;
  /** The sequence number of the first block. Older messages belong to a different upload. */
  start: number;
  next: number;
  size: number;
}

interface Observer {
  target: string;
  path: string;
  /** The number of the request: each notification belongs to it. */
  piv: string;
  /** The request, encrypted. */
  request: string;
}

/** What the core returns for an encrypted request. */
interface Opened {
  save?: Uint8Array;
  request?: RawRequest;
  block1?: { num: number; more: boolean; size: number };
  piv?: Uint8Array;
  binding?: core.OscoreBinding;
  refusal?: PlainResponse;
}

/** What to do with a request that is one block of an upload. */
type Step =
  | { kind: 'refuse'; code: string; text: string; late?: true }
  | { kind: 'part'; upload: Upload; num: number }
  | { kind: 'last'; body: Uint8Array };

const KEEP = 8;
/** Bytes of all kept answers. More would make the record too large for some stores. */
const MAX_KEPT = 2400;
/** Bytes of one block inside the encryption. */
const BLOCK = 512;
/** Large answers to commands that wait for requests for their next blocks. */
const ANSWERS = 8;
/** Bytes. A larger answer to a command is one message, and the server outside makes the blocks. */
const MAX_ANSWER = 8000;
/** An observer that `serveUdp` knows, and not `push`. */
const UDP = 'udp ';
const MAX_BLOCKS = 128;
const MAX_OBSERVERS = 8;

const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const bytes = (s: string) => Uint8Array.from(s.match(/../g) ?? [], (x) => parseInt(x, 16));
const text = (code: number) => `${code >> 5}.${String(code & 31).padStart(2, '0')}`;
const refuse = (code: number, message: string): PlainResponse => ({
  code,
  options: [[14, new Uint8Array()]],
  payload: new TextEncoder().encode(message),
});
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
 * Uploads in blocks work across instances too: the blocks wait in `store`, encrypted. One device has
 * one upload at a time, and a new one ends the old one. Not included: Group OSCORE.
 */
export class SecureApp extends CoapApp {
  override readonly encrypted: boolean = true;
  readonly #app: CoapApp;
  readonly #options: SecureOptions;

  constructor(app: CoapApp, options: SecureOptions) {
    super({ recognize: [OSCORE], discovery: false, ...('token' in options ? { token: options.token } : {}) });
    this.#app = app;
    this.#options = options;
  }

  override async dispatch(
    raw: RawRequest,
    _identity?: string,
    canObserve = false,
    _id?: string,
    from?: Sender,
  ): Promise<CoapResponse> {
    const target = canObserve && from ? udpTarget(from, raw) : undefined;
    const sender = senderOf(raw);
    // The server outside ends the observation for this too. The number inside can be the old one.
    if (target && sender && raw.options.some(([n, v]) => n === OBSERVE && v.at(-1) === 1)) {
      await this.forget(sender.kid, target, sender.kidContext);
    }
    return plain(await this.#answer(raw, target));
  }

  /** The new state for an observer of `serveUdp`. */
  override async changed({ raw, from }: Observed, path: string[]): Promise<CoapResponse | undefined> {
    const sender = senderOf(raw);
    const device = sender && (await this.#options.keys(sender.kid, sender.kidContext));
    if (!device) return new CoapResponse(null, { code: '4.01' });
    const target = udpTarget(from, raw);
    const r = await this.#notification(sender, device, target, pathKey(path));
    if (r && !r.goesOn) await this.forget(sender.kid, target, sender.kidContext);
    return r && plain(r.message);
  }

  /**
   * Answers one encrypted request. `target` says how to reach the device later, for example a
   * connection ID. The device can observe only if there is a `target` and the option `push`.
   */
  async answer(raw: RawRequest, target?: string): Promise<PlainResponse> {
    return this.#answer(raw, this.#options.push && target);
  }

  async #answer(raw: RawRequest, target?: string): Promise<PlainResponse> {
    const sender = senderOf(raw);
    if (!sender) return refuse(0x81, 'use OSCORE');
    const device = await this.#options.keys(sender.kid, sender.kidContext);
    if (!device) return refuse(0x81, 'Security context not found');
    const key = await recordKey(sender, device);
    const id = requestId(raw);
    const { store, waitMs = 10_000 } = this.#options;
    const keys = keysOf(device, sender);
    const cipher = new core.StoreCipher(device.masterSecret, device.masterSalt ?? new Uint8Array(), sender.kid);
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
          const claim = keys.open(state, raw.method, raw.options, raw.payload, this.#app.recognize) as Opened;
          if (!claim.save) return claim.refusal!;
          try {
            const by = crypto.randomUUID();
            const requests = [...record.requests, { id, by }].slice(-KEEP);
            const next: StoredRecord = { ...record, state: hex(claim.save), requests };
            const step = await this.#step(key, cipher, record.upload, claim, id);
            if (step && !(step.kind === 'refuse' && step.late)) delete next.upload;
            if (step?.kind === 'part') {
              next.upload = step.upload;
              // First the data, then the number. A block that nobody counts does no harm.
              await this.#put(slot(key, step.num), step.upload.id, cipher, claim.request!.payload);
            }
            const watch = this.#watch(cipher, claim, target);
            if (watch) {
              // Before the handler reads the state: so no change is missed.
              next.observers = (record.observers ?? []).filter((o) => o.target !== target);
              if (watch.start) next.observers = limitedObservers([...next.observers, watch.start]);
            }
            if (await this.#claimed(key, next, stored?.version, id, by)) {
              if (claim.refusal) return await this.#keep(key, id, claim.refusal);
              // From here, no other server can run this request.
              const next = later(claim.request!);
              const r = next
                ? await this.#kept(key, cipher, claim.request!)
                : await this.#run(step, claim.request!, device.name, watch?.start !== undefined, id);
              const large = !next && claim.request!.method !== 1 && r.payload.length > blockSize(claim.request!);
              const options = large ? await this.#keepLarge(key, cipher, claim, r) : r.options;
              const observed = r.options.some(([n]) => n === OBSERVE);
              const sealed = keys.seal(claim.binding!, parseCode(r.code), options, r.payload) as PlainResponse;
              return await this.#keep(key, id, sealed, watch?.start && !observed ? target : undefined);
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
      cipher.free();
    }
  }

  async #run(step: Step | undefined, request: RawRequest, name: string, observe: boolean, id: string) {
    if (step?.kind === 'refuse') return new CoapResponse(step.text, { code: step.code });
    if (step?.kind === 'part') return new CoapResponse(null, { code: '2.31' });
    const full = step ? { ...request, payload: step.body } : request;
    return this.#app.dispatch(full, name, observe, id);
  }

  async #step(
    key: string,
    cipher: core.StoreCipher,
    old: Upload | undefined,
    { request, block1: block, piv }: Opened,
    id: string,
  ): Promise<Step | undefined> {
    if (!request || !block || (block.num === 0 && !block.more)) return undefined;
    const refuse = (code: string, text: string): Step => ({ kind: 'refuse', code, text });
    const { num, more, size } = block;
    // Somebody in the network can hold back a block and send it during the next upload to the same
    // path. The encryption is right, so only its number shows it (RFC 9175 section 3.1).
    const number = piv!.reduce((n, b) => n * 256 + b, 0);
    if (old && number <= old.start) return { kind: 'refuse', code: '4.08', text: 'an older upload', late: true };
    const { payload } = request;
    if (payload.length > size || (more && payload.length !== size)) return refuse('4.00', 'wrong block length');
    if (num >= MAX_BLOCKS || num * size + payload.length > (this.#options.maxBody ?? 64 * 1024)) {
      return refuse('4.13', 'upload too large');
    }
    const options = request.options.filter(([n]) => n !== BLOCK1 && n !== SIZE1 && n !== OSCORE);
    const match = await digest(JSON.stringify([request.method, options.map(([n, v]) => [n, hex(v)])]));
    if (num === 0) return { kind: 'part', upload: { id, match, start: number, next: 1, size }, num };
    const fits = old && old.match === match && old.size === size;
    // The device did not get the answer to a block and sends it again, with a new number.
    if (fits && more && num === old.next - 1) return { kind: 'part', upload: old, num };
    if (!fits || num !== old.next) return refuse('4.08', 'send the upload again');
    if (more) return { kind: 'part', upload: { ...old, next: num + 1 }, num };
    const { store } = this.#options;
    const places = Array.from({ length: num }, (_, i) => slot(key, i));
    const rows = await Promise.all(places.map((place) => store.load(place)));
    const parts = rows.map((row, i) => row && cipher.open(`${places[i]} ${old.id}`, bytes(row.data)));
    if (parts.some((p) => p?.length !== size)) return refuse('4.08', 'send the upload again');
    const body = new Uint8Array(num * size + payload.length);
    parts.forEach((p, i) => body.set(p!, i * size));
    body.set(payload, num * size);
    return { kind: 'last', body };
  }

  /**
   * Keeps one block. An instance that was stopped can write late, over a block of the next upload.
   * That block then does not open with the name of its upload, and the device sends it all again.
   */
  async #put(place: string, name: string, cipher: core.StoreCipher, data: Uint8Array): Promise<void> {
    const { store } = this.#options;
    const sealed = hex(cipher.seal(random13(), `${place} ${name}`, data));
    for (let i = 0; i < 20; i++) {
      const row = await store.load(place);
      if (row?.data === sealed || (await store.save(place, sealed, row?.version))) return;
      await sleep(Math.random() * 20 * (i + 1));
    }
    throw new Error('the block changes too often');
  }

  /**
   * Keeps a large answer, so that requests for its next blocks do not run the command again.
   * Returns the options with the tag of the answer.
   */
  async #keepLarge(key: string, cipher: core.StoreCipher, claim: Opened, r: CoapResponse): Promise<Option[]> {
    const options = [...r.options];
    if (!options.some(([n]) => n === ETAG)) options.push([ETAG, bytes(await digest(hex(r.payload))).slice(0, 8)]);
    try {
      if (r.payload.length > MAX_ANSWER) throw new RangeError('too large to keep');
      let number = 0;
      await change(this.#options.store, key, (record) => (number = record?.large ?? 0, record && { ...record, large: number + 1 }));
      const head = new TextEncoder().encode(`${JSON.stringify([number, r.code, options.map(([n, v]) => [n, hex(v)])])}\n`);
      const data = new Uint8Array(head.length + r.payload.length);
      data.set(head);
      data.set(r.payload, head.length);
      await this.#put(`${key}-answer-${number % ANSWERS}`, await commandOf(claim.request!), cipher, data);
    } catch (error) {
      // libcoap cannot read this, but the others get the answer.
      claim.binding!.one_message();
      if (!(error instanceof RangeError)) console.error('CoAP answer not stored', error);
    }
    return options;
  }

  /** The kept answer that a request for a later block wants. */
  async #kept(key: string, cipher: core.StoreCipher, request: RawRequest): Promise<CoapResponse> {
    const command = await commandOf(request);
    const tag = request.options.find(([n]) => n === ETAG)?.[1];
    const places = Array.from({ length: ANSWERS }, (_, i) => `${key}-answer-${i}`);
    const rows = await Promise.all(places.map((place) => this.#options.store.load(place)));
    let newest = -1;
    let found = new CoapResponse('the answer is gone', { code: '4.08' });
    rows.forEach((row, i) => {
      const data = row && cipher.open(`${places[i]} ${command}`, bytes(row.data));
      if (!data) return;
      const end = data.indexOf(10);
      const [number, code, packed] = JSON.parse(new TextDecoder().decode(data.subarray(0, end)));
      const options: Option[] = packed.map(([n, v]: [number, string]) => [n, bytes(v)]);
      const mine = !tag || options.some(([n, v]) => n === ETAG && hex(v) === hex(tag));
      if (!mine || number <= newest) return;
      newest = number;
      found = new CoapResponse(data.slice(end + 1), { code, options });
    });
    return found;
  }

  /** `undefined`: the request says nothing about observing, or nobody can send notifications. */
  #watch(cipher: core.StoreCipher, { request, piv }: Opened, target?: string): { start?: Observer } | undefined {
    const value = request?.options.find(([n]) => n === OBSERVE)?.[1];
    if (!request || !value || target === undefined) return undefined;
    const number = value.reduce((n, b) => n * 256 + b, 0);
    if (number === 1) return {};
    if (number !== 0) return undefined;
    const plain = JSON.stringify([request.method, request.options.map(([n, v]) => [n, hex(v)]), hex(request.payload)]);
    const sealed = cipher.seal(random13(), target, new TextEncoder().encode(plain));
    // More than the store should keep for one device.
    if (sealed.length > 1000) return undefined;
    return { start: { target, path: pathKey(request.path), piv: hex(piv!), request: hex(sealed) } };
  }

  /**
   * The resource at `path` changed: runs its handler again for each connection on which this device
   * observes it, and sends the result with `push`. Any instance can do it. Returns the number of
   * notifications that went out.
   */
  async notify(kid: Uint8Array, path: string, kidContext?: Uint8Array): Promise<number> {
    const { store, push } = this.#options;
    const sender = kidContext ? { kid, kidContext } : { kid };
    const device = await this.#options.keys(kid, kidContext);
    if (!device || !push) return 0;
    const key = await recordKey(sender, device);
    const wanted = pathKey(path.split('/').filter(Boolean));
    const mine = (record: StoredRecord | undefined) => 
      record?.observers?.filter((o) => o.path === wanted && !o.target.startsWith(UDP)) ?? [];
    const first = await store.load(key);
    let sent = 0;
    for (const { target } of mine(first && JSON.parse(first.data))) {
      const r = await this.#notification(sender, device, target, wanted);
      if (!r) continue;
      const delivered = await push(target, r.message);
      if (delivered) sent++;
      // The connection is gone, or the resource is (RFC 7641 section 4.2).
      if (!delivered || !r.goesOn) await this.forget(kid, target, kidContext);
    }
    return sent;
  }

  /** The new state of `path`, encrypted. `undefined`: `target` does not observe it. */
  async #notification(
    sender: { kid: Uint8Array; kidContext?: Uint8Array },
    device: DeviceKeys,
    target: string,
    path: string,
  ): Promise<{ message: PlainResponse; goesOn: boolean } | undefined> {
    const keys = keysOf(device, sender);
    const cipher = new core.StoreCipher(device.masterSecret, device.masterSalt ?? new Uint8Array(), sender.kid);
    try {
      const mine = (r: StoredRecord) => r.observers?.find((o) => o.target === target && o.path === path);
      const claim = await this.#claimNumber(await recordKey(sender, device), keys, cipher, mine);
      if (!claim) return undefined;
      try {
        const r = await this.#app.dispatch(claim.request, device.name, true);
        const goesOn = r.options.some(([n]) => n === OBSERVE);
        return { message: keys.seal(claim.binding, parseCode(r.code), r.options, r.payload) as PlainResponse, goesOn };
      } finally {
        claim.binding.free();
      }
    } finally {
      keys.free();
      cipher.free();
    }
  }

  /** Reserves the number of one notification. No other instance can use it, also after a crash. */
  async #claimNumber(
    key: string,
    keys: core.OscoreKeys,
    cipher: core.StoreCipher,
    find: (record: StoredRecord) => Observer | undefined,
  ): Promise<{ request: RawRequest; binding: core.OscoreBinding } | undefined> {
    const { store } = this.#options;
    for (let i = 0; i < 20; i++) {
      const stored = await store.load(key);
      const record: StoredRecord | undefined = stored && JSON.parse(stored.data);
      const observer = record && !record.removed ? find(record) : undefined;
      if (!record?.state || !observer) return undefined;
      const plain = cipher.open(observer.target, bytes(observer.request));
      if (!plain) return undefined;
      const [method, packedOptions, payload] = JSON.parse(new TextDecoder().decode(plain));
      const options: Option[] = packedOptions.map(([n, v]: [number, string]) => [n, bytes(v)]);
      const body = bytes(payload);
      const claim = keys.notification(
        bytes(record.state),
        bytes(observer.piv),
        method,
        options,
        body,
        this.#app.recognize,
      ) as { save: Uint8Array; request: RawRequest; binding: core.OscoreBinding } | undefined;
      if (!claim) return undefined;
      // If the reply to this write is lost, the number is lost too. That does no harm.
      const next: StoredRecord = { ...record, state: hex(claim.save) };
      try {
        if (await store.save(key, JSON.stringify(next), stored!.version)) return claim;
      } catch (error) {
        claim.binding.free();
        throw error;
      }
      claim.binding.free();
      await sleep(Math.random() * 20 * (i + 1));
    }
    throw new Error('the record changes too often');
  }

  /** The connection `target` is closed. Without a `target`: all connections of the device. */
  async forget(kid: Uint8Array, target?: string | ((target: string) => boolean), kidContext?: Uint8Array): Promise<void> {
    const gone = typeof target === 'function' ? target : (t: string) => target === undefined || t === target;
    const device = await this.#options.keys(kid, kidContext);
    if (!device) return;
    await change(this.#options.store, await recordKey(kidContext ? { kid, kidContext } : { kid }, device), (record) => {
      const left = record?.observers?.filter((o) => !gone(o.target)) ?? [];
      if (!record?.observers || left.length === record.observers.length) return undefined;
      return { ...record, observers: left };
    });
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

  /**
   * Keeps the answer for a repeated request. The answer also goes out if this fails. If there are
   * too many large ones, a repetition of an old request gets 5.03, and does not run again.
   */
  async #keep(key: string, id: string, answer: PlainResponse, notObserved?: string): Promise<PlainResponse> {
    try {
      await change(this.#options.store, key, (record) => {
        const entry = record?.requests.find((r) => r.id === id);
        if (!record || !entry) return undefined;
        entry.answer = packed(answer);
        let size = 0;
        for (const r of [...record.requests].reverse()) {
          size += (r.answer?.payload.length ?? 0) / 2;
          if (r.answer && size > MAX_KEPT) r.answer = packed(refuse(0xa3, 'the result is not kept'));
        }
        if (notObserved !== undefined) {
          record.observers = record.observers?.filter((o) => o.target !== notObserved) ?? [];
        }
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
   *
   * Call it before you delete the keys: it throws if `keys` does not find them.
   */
  async revoke(kid: Uint8Array, kidContext?: Uint8Array): Promise<void> {
    const device = await this.#options.keys(kid, kidContext);
    if (!device) throw new Error('no keys for this device: revoke it before you delete them');
    const key = await recordKey(kidContext ? { kid, kidContext } : { kid }, device);
    await change(this.#options.store, key, () => ({ requests: [], removed: true }));
  }
}

/**
 * If there is one too many, it drops the oldest one with a newer one for the same path, else the
 * oldest. A client whose cancellation was lost observes the same path again.
 */
function limitedObservers(all: Observer[]): Observer[] {
  if (all.length <= MAX_OBSERVERS) return all;
  const double = all.findIndex((o, i) => all.some((p, j) => j > i && p.path === o.path));
  return all.filter((_, i) => i !== Math.max(double, 0));
}

const slot = (key: string, num: number) => `${key}-block-${num}`;
const pathKey = (segments: string[]) => segments.map(encodeURIComponent).join('/');
const udpTarget = (from: Sender, raw: RawRequest) => `${UDP}${from.session ?? `${from.port} ${from.address}`} ${hex(raw.token ?? new Uint8Array())}`;
/** GET and FETCH change nothing, so they can run again for each block. But a client can leave out the query of a FETCH there. */
const runsAgain = (r: RawRequest) => r.method === 1 || (r.method === 5 && r.payload.length > 0);
const block2 = (r: RawRequest) => r.options.find(([n]) => n === BLOCK2)?.[1].reduce((n, b) => n * 256 + b, 0);
const later = (r: RawRequest) => !runsAgain(r) && (block2(r) ?? 0) >> 4 > 0;
const blockSize = (r: RawRequest) => Math.min(BLOCK, 16 << ((block2(r) ?? 7) & 7));
const random13 = () => crypto.getRandomValues(new Uint8Array(13));

async function digest(data: string): Promise<string> {
  return hex(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(data))).slice(0, 16));
}

/** What a request for the next block repeats. */
function commandOf(r: RawRequest): Promise<string> {
  const same = r.options.filter(([n]) => n === PATH || n === QUERY || n === ACCEPT);
  return digest(JSON.stringify([r.method, same.map(([n, v]) => [n, hex(v)])]));
}

function keysOf(device: DeviceKeys, sender: { kid: Uint8Array; kidContext?: Uint8Array }): core.OscoreKeys {
  return new core.OscoreKeys(
    device.masterSecret,
    device.masterSalt ?? new Uint8Array(),
    device.serverId ?? Uint8Array.of(0x53),
    sender.kid,
    sender.kidContext,
    device.algorithm,
  );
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
