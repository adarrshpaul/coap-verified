import { createSocket } from 'node:dgram';
import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';
import { CoapResponse } from './app.js';
import { now } from './engine.js';
import { parseCode, uint, type Method, type Option } from './message.js';
import { toCoap, type PlainMessage } from './sealed.js';
import type { Algorithm } from './secure.js';
import { call, Handle, random } from './values.js';

const METHODS = { GET: 1, POST: 2, PUT: 3, DELETE: 4, FETCH: 5, PATCH: 6, IPATCH: 7 };
const OBSERVE = 6;
const CONTENT_FORMAT = 12;
const ACCEPT = 17;
const ETAG = 4;
const MAX_AGE = 14;
const BLOCK2 = 23;
const OSCORE = 9;
const ECHO = 252;
const MAX_TRIES = 4;

/**
 * - `timeout`: no answer, also after all repetitions. The server can have the request or not.
 * - `rejected`: the server does not know this request.
 * - `invalid`: the response is not complete, too long, or not valid.
 * - `unprotected`: the response has no correct encryption. `response` can say why, but anybody in
 *   the network can write it.
 * - `handshake`: the server did not prove its key or its certificate. `cause` says why.
 * - `closed`: you closed the client.
 */
export type Failure = 'timeout' | 'handshake' | 'rejected' | 'invalid' | 'unprotected' | 'closed';

export class RequestError extends Error {
  override readonly name = 'RequestError';

  constructor(
    readonly reason: Failure,
    readonly response?: CoapResponse,
    options?: ErrorOptions,
  ) {
    super(`CoAP request failed: ${reason}${response ? ` (${response.code})` : ''}`, options);
  }
}

/** The OSCORE keys of this client (RFC 8613). */
export interface ClientKeys {
  masterSecret: Uint8Array;
  masterSalt?: Uint8Array;
  /** The ID of this client: the `kid` that the server sees. */
  clientId: Uint8Array;
  /** Default: the byte 0x53, as in `DeviceKeys`. */
  serverId?: Uint8Array;
  /** The same as in `DeviceKeys`. */
  algorithm?: Algorithm;
  /**
   * How to never use a number two times with the same keys, which would open the encryption:
   *
   * - an object that keeps one number in permanent memory. `load` gives the last one, or 0 for new
   *   keys only. `save` must be complete before it returns. It runs one time for 100 messages.
   *   Use this for `SecureApp`.
   * - `'renew'`: new keys after each start (Appendix B.2). The server must support this, for
   *   example `RenewApp` or libcoap.
   */
  numbers: NumberStore | 'renew';
}

export interface NumberStore {
  load(): number | Promise<number>;
  save(next: number): void | Promise<void>;
}

/** A secret that the server has too. At least 16 random bytes. DTLS 1.2. */
export interface SharedKey {
  identity: string;
  key: Uint8Array;
}

/** All texts are PEM. DTLS 1.3, or 1.2 if the server has nothing newer. ECDSA only, not RSA. */
export interface Certificates {
  /** The authority of the server. There is no default. */
  ca: string;
  /** Our own, if the server asks who we are. `chain` starts with our certificate. */
  certificate?: { chain: string; key: string };
  /** The name in the certificate of the server. Default: the host of the address. */
  server?: string;
}

export interface ClientOptions {
  /** OSCORE: encryption of each message, also through proxies. */
  keys?: ClientKeys;
  /** For `coaps://`: encryption of the connection. */
  dtls?: SharedKey | Certificates;
  /** Largest response in bytes. Default 1 MiB. */
  maxBody?: number;
  /** The server is a proxy: requests can then have a full address, `coap://other.example/path`. */
  proxy?: boolean;
}

export interface RequestOptions {
  payload?: Uint8Array | string;
  contentFormat?: number;
  /** The Content-Format that you want to have. */
  accept?: number;
  options?: Option[];
  /** `false` sends the request one time only. Default `true`. */
  confirmable?: boolean;
  signal?: AbortSignal;
}

/** `stale`: the last state is too old, and nobody knows the new one. The observation goes on. */
export interface Notification {
  response: CoapResponse;
  stale: boolean;
}

type Message = PlainMessage & { confirmable: boolean };
interface Event {
  id: number;
  kind: 'response' | 'rejected' | 'timeout' | 'failed' | 'stale';
  response?: PlainMessage;
}
type Listener = (event: Event | { kind: 'closed' } | { kind: 'handshake'; cause: Error }) => void;

/** What the client needs from a socket. */
export interface ClientSocket {
  on(event: 'message', listener: (bytes: Uint8Array) => void): unknown;
  on(event: 'error', listener: (error: Error) => void): unknown;
  send(bytes: Uint8Array, callback: () => void): void;
  close(): void;
  /** Ends the session, because the server does not know it any more. */
  reset?(): void;
}

/** Encrypts requests and decrypts their responses. */
interface Channel {
  handle: Handle;
  numbers?: { store: NumberStore; next: number; limit: number };
}

/**
 * A client for one server. `uri` is for example `coap://192.0.2.1` or `coap://lamp.example:5683`.
 *
 * It repeats lost messages, joins large bodies from blocks, and answers the address checks of a
 * server. Without `dtls`, `keys` or `login`, there is no encryption. `coaps://` needs `dtls`.
 */
export async function connect(uri: string, options: ClientOptions = {}): Promise<CoapClient> {
  const { scheme, host, port, options: target } = call('uri.parse', uri);
  if (scheme !== 'coap' && scheme !== 'coaps') throw new TypeError(`${scheme} is not possible here, only coap and coaps`);
  if ((scheme === 'coaps') !== (options.dtls !== undefined)) throw new TypeError('coaps:// and the option dtls belong together');
  if (target.some(([n]: Option) => n !== 3)) throw new TypeError('give the path to each request');
  const { address, family } = isIP(host) ? { address: host, family: isIP(host) } : await lookup(host);
  const keys = options.keys && (await channelOf(options.keys));
  const socket = createSocket(family === 6 ? 'udp6' : 'udp4');
  await new Promise<void>((resolve, reject) => {
    socket.once('error', reject);
    // The system then drops datagrams from each other address.
    socket.connect(port, address, () => {
      socket.off('error', reject);
      resolve();
    });
  });
  if (!options.dtls) return new CoapClient(socket, target, options, keys);
  try {
    const { SecureSocket } = await import('./dtls.js');
    return new CoapClient(new SecureSocket(socket, options.dtls, host), target, options, keys);
  } catch (error) {
    socket.close();
    throw error;
  }
}

async function channelOf(keys: ClientKeys): Promise<Channel> {
  const { masterSecret, masterSalt = new Uint8Array(), clientId, serverId = Uint8Array.of(0x53), numbers, algorithm } = keys;
  if (numbers === 'renew') {
    return { handle: new Handle('renew.client', masterSecret, masterSalt, clientId, serverId, random(8), algorithm) };
  }
  const next = await numbers.load();
  if (!Number.isSafeInteger(next) || next < 0) throw new TypeError('the stored number is damaged');
  const handle = new Handle('oscore', masterSecret, masterSalt, clientId, serverId, next, algorithm);
  return { handle, numbers: { store: numbers, next, limit: next } };
}

export class CoapClient {
  readonly #socket: ClientSocket;
  readonly #base: Option[];
  readonly #proxy: boolean;
  readonly #maxBody: number;
  readonly #client: Handle;
  readonly #listeners = new Map<number, Listener>();
  #channel: Channel | undefined;
  /** Messages get their numbers one after the other. */
  #turn: Promise<unknown> = Promise.resolve();
  #timer: ReturnType<typeof setTimeout> | undefined;
  #closed = false;

  /** Use `connect`. */
  constructor(socket: ClientSocket, base: Option[], options: ClientOptions, channel?: Channel) {
    this.#socket = socket;
    this.#base = base;
    this.#proxy = options.proxy ?? false;
    this.#maxBody = options.maxBody ?? 1024 * 1024;
    this.#channel = channel;
    // Always: the server can answer with encryption only after a login.
    this.#client = new Handle('client', random(8), this.#maxBody, [OSCORE]);
    socket.on('message', (bytes) => {
      if (!this.#closed) this.#step(this.#client.call('receive', bytes, now()));
    });
    socket.on('error', (cause) => {
      // Else for example a closed port. The server can start later, so the client goes on.
      if (cause.name !== 'HandshakeError') return;
      for (const listener of this.#listeners.values()) listener({ kind: 'handshake', cause });
    });
  }

  get(path: string, options?: RequestOptions): Promise<CoapResponse> {
    return this.request('GET', path, options);
  }

  post(path: string, payload?: Uint8Array | string, options?: RequestOptions): Promise<CoapResponse> {
    return this.request('POST', path, { ...options, ...(payload !== undefined && { payload }) });
  }

  put(path: string, payload?: Uint8Array | string, options?: RequestOptions): Promise<CoapResponse> {
    return this.request('PUT', path, { ...options, ...(payload !== undefined && { payload }) });
  }

  delete(path: string, options?: RequestOptions): Promise<CoapResponse> {
    return this.request('DELETE', path, options);
  }

  /** Returns the response, also if its code is an error such as 4.04. Throws a `RequestError`. */
  async request(method: Method, path: string, options: RequestOptions = {}): Promise<CoapResponse> {
    const message = this.#message(method, path, options);
    for await (const { response } of this.#exchange(message, options.signal)) return response;
    throw new RequestError('closed');
  }

  /**
   * The state now, and then each new state (RFC 7641). If your loop is slow, it gets only the newest
   * one. The end of the loop ends the observation. The sequence ends if the server ends it. If the
   * state becomes stale, for example after a restart of the server, the client observes again
   * after 5 to 15 seconds.
   */
  observe(path: string, options: Omit<RequestOptions, 'payload'> = {}): AsyncGenerator<Notification, void, void> {
    const message = this.#message('GET', path, options);
    message.options.push([OBSERVE, new Uint8Array()]);
    return this.#exchange(message, options.signal);
  }

  /**
   * Sends an access token to the device and uses its keys from now on (RFC 9203). `grant` is the
   * payload of the answer from the authorization server.
   */
  async login(grant: Uint8Array): Promise<void> {
    const handle = new Handle('login', grant, random(4), random(8));
    const response = await this.send(handle.call('request'), null);
    if (response.code !== '2.01') throw new RequestError('rejected', response);
    handle.call('finish', { code: parseCode(response.code), options: response.options, payload: response.payload });
    this.#channel = { handle };
  }

  /** Changes the rights of the login with a new token. */
  async update(token: Uint8Array): Promise<void> {
    if (!this.#channel) throw new TypeError('log in first');
    const response = await this.send(call('ace.update', token));
    if (response.code !== '2.01') throw new RequestError('rejected', response);
  }

  close(): void {
    if (this.#closed) return;
    this.#closed = true;
    clearTimeout(this.#timer);
    this.#socket.close();
    this.#client.free();
    for (const listener of this.#listeners.values()) listener({ kind: 'closed' });
    this.#listeners.clear();
  }

  #message(method: Method, path: string, o: RequestOptions): Message {
    const full = !path.startsWith('/');
    if (full && !this.#proxy) throw new TypeError('a path starts with /, and a full address needs a proxy');
    const target: Option[] = full ? call('uri.proxy', path) : [...this.#base, ...call('uri.options', path)];
    const options: Option[] = [...target, ...(o.options ?? [])];
    if (o.contentFormat !== undefined) options.push([CONTENT_FORMAT, uint(o.contentFormat)]);
    if (o.accept !== undefined) options.push([ACCEPT, uint(o.accept)]);
    const payload = typeof o.payload === 'string' ? new TextEncoder().encode(o.payload) : (o.payload ?? new Uint8Array());
    return { code: METHODS[method], options, payload, confirmable: o.confirmable ?? true };
  }

  /** @internal A message from the core. `null`: without encryption. */
  async send(message: Message, channel: Channel | null = this.#channel ?? null): Promise<CoapResponse> {
    for await (const { response } of this.#exchange(message, undefined, channel)) return response;
    throw new RequestError('closed');
  }

  /** Reserves numbers before their use, so a stop of the program can never repeat one. */
  #protect(channel: Channel, message: Message): Promise<{ message: Message; id: number }> {
    const work = this.#turn.then(async () => {
      const n = channel.numbers;
      if (n && n.next >= n.limit) {
        const limit = channel.handle.call('reserve', 100);
        await n.store.save(limit);
        n.limit = limit;
      }
      const result = channel.handle.call('protect', message);
      if (n) n.next++;
      return result;
    });
    this.#turn = work.catch(() => {});
    return work;
  }

  async *#exchange(
    message: Message,
    signal?: AbortSignal,
    channel: Channel | null = this.#channel ?? null,
  ): AsyncGenerator<Notification, void, void> {
    let last: CoapResponse | undefined;
    for await (const { answer } of this.#raw(message, signal, channel)) {
      if (answer) {
        last = toCoap(channel ? await this.#join(channel, message, answer, signal) : answer);
        yield { response: last, stale: false };
      } else if (last) {
        yield { response: last, stale: true };
      }
    }
  }

  /** Without an `answer`, the last one is too old, and the client asks again. */
  async *#raw(
    message: Message,
    signal?: AbortSignal,
    channel?: Channel | null,
  ): AsyncGenerator<{ answer?: PlainMessage }, void, void> {
    const observes = message.options.some(([n]) => n === OBSERVE);
    let plain = message;
    let stale = false;
    for (let tries = 1; ; tries++) {
      signal?.throwIfAborted();
      if (this.#closed) throw new RequestError('closed');
      const sealed = channel && (await this.#protect(channel, plain));
      if (this.#closed) throw new RequestError('closed');
      // Only the newest state has a meaning.
      let newest: Parameters<Listener>[0] | undefined;
      let wake = () => {};
      const hear: Listener = (event) => {
        // The core cannot see the Max-Age inside the encryption.
        if (sealed && event.kind === 'stale') return;
        newest = event;
        wake();
      };
      const abort = () => wake();
      signal?.addEventListener('abort', abort);
      const step = this.#client.call('send', sealed?.message ?? plain, now());
      const id: number = step.id;
      this.#listeners.set(id, hear);
      this.#step(step);
      let again = false;
      let old: ReturnType<typeof setTimeout> | undefined;
      try {
        while (!again) {
          while (!newest && !signal?.aborted) await new Promise<void>((resolve) => (wake = resolve));
          signal?.throwIfAborted();
          const event = newest!;
          newest = undefined;
          if (event.kind === 'closed') throw new RequestError('closed');
          if (event.kind === 'handshake') throw new RequestError('handshake', undefined, { cause: event.cause });
          if (event.kind === 'stale') {
            stale = true;
            yield {};
            // The new state can be on its way. 5 to 15 seconds: RFC 7641 section 3.3.1.
            clearTimeout(old);
            old = setTimeout(() => ((newest ??= { kind: 'timeout' } as Parameters<Listener>[0]), wake()), 5000 + Math.random() * 10000);
            continue;
          }
          // The server can have lost the observation, or it is off for some time.
          if (event.kind === 'timeout' && stale) {
            tries = 0;
            again = true;
            break;
          }
          if (event.kind !== 'response') {
            throw new RequestError(event.kind === 'failed' ? 'invalid' : event.kind);
          }
          const answer = sealed ? this.#unprotect(channel!, sealed.id, event.response!) : event.response!;
          const echo = answer?.options.find(([n]) => n === ECHO);
          if (!answer || (sealed && answer.code === 0x81 && echo)) {
            if (tries >= MAX_TRIES) throw new RequestError('rejected', answer && toCoap(answer));
            // The server wants to see that the request is new, or it has new keys.
            if (echo) plain = { ...message, options: [...message.options, echo] };
            again = true;
            break;
          }
          const observed = answer.options.some(([n]) => n === OBSERVE);
          const asksProof = sealed && event.response!.options.some(([n]) => n === ECHO);
          if (observes && !observed && asksProof && answer.code >> 5 === 2 && tries < MAX_TRIES) {
            // The server does not know our address yet, so it did not register us. The core sends
            // the proof with the next request, and that must be a new one: a copy is a replay.
            again = true;
            break;
          }
          stale = false;
          clearTimeout(old);
          if (sealed && observed) {
            const age = answer.options.find(([n]) => n === MAX_AGE)?.[1].reduce((n, b) => n * 256 + b, 0) ?? 60;
            // A timer cannot wait longer than 2^31 ms.
            old = setTimeout(() => ((newest ??= { kind: 'stale' } as Parameters<Listener>[0]), wake()), Math.min(age * 1000, 2 ** 31 - 1));
          }
          yield { answer };
          if (!observes || answer.code >> 5 !== 2 || !observed) return;
        }
      } finally {
        clearTimeout(old);
        signal?.removeEventListener('abort', abort);
        this.#listeners.delete(id);
        if (!this.#closed) this.#step(this.#client.call('cancel', id, now()));
        if (sealed) channel!.handle.call('forget', sealed.id);
      }
    }
  }

  /** `undefined`: the server has new keys, and the request must go out again. */
  #unprotect(channel: Channel, id: number, response: PlainMessage): PlainMessage | undefined {
    let result: { response?: PlainMessage; again?: boolean };
    try {
      result = channel.handle.call('unprotect', id, response, random(8));
    } catch (cause) {
      throw new RequestError('unprotected', toCoap(response), { cause });
    }
    return result.response;
  }

  /** Gets the other blocks of a large response, if the server made blocks inside the encryption. */
  async #join(channel: Channel, message: Message, first: PlainMessage, signal?: AbortSignal): Promise<PlainMessage> {
    let part = first;
    let block = blockOf(part);
    if (!block?.more && !block?.num) return first;
    // Only for these methods, a second request changes nothing. For the others, the server keeps the
    // answer, and the tag says which one. Our request for block 0 would run the command again.
    const command = message.code !== METHODS.GET && message.code !== METHODS.FETCH;
    const tag = first.options.find(([n]) => n === ETAG);
    const options = message.options.filter(([n]) => n !== OBSERVE && n !== BLOCK2);
    if (command && tag) options.push(tag);
    const ask = async (num: number, szx: number): Promise<PlainMessage> => {
      const next = { ...message, options: [...options, [BLOCK2, uint(num * 16 + szx)] as Option] };
      if (command) next.payload = new Uint8Array();
      for await (const m of this.#raw(next, signal, channel)) if (m.answer) return m.answer;
      throw new RequestError('closed');
    };
    for (let tries = 1; tries <= MAX_TRIES; tries++) {
      const head = part;
      const szx = block?.szx ?? 6;
      const parts: Uint8Array[] = [];
      let size = 0;
      for (let num = 0; block && block.num === num && block.szx === szx && sameTag(head, part); num++) {
        parts.push(part.payload);
        size += part.payload.length;
        if (size > this.#maxBody || (block.more && part.payload.length !== 16 << szx)) throw new RequestError('invalid');
        if (!block.more) {
          const payload = new Uint8Array(size);
          parts.reduce((at, p) => (payload.set(p, at), at + p.length), 0);
          return { ...first, code: head.code, options: joined(first, head), payload };
        }
        part = await ask(num + 1, szx);
        block = blockOf(part);
      }
      // The resource changed between two blocks.
      if (command) throw new RequestError('invalid');
      if (part.code >> 5 !== 2) return part;
      part = await ask(0, szx);
      block = blockOf(part);
      if (part.code >> 5 !== 2 || !block) return part;
    }
    throw new RequestError('invalid');
  }

  #step(step: { send: Uint8Array[]; events: Event[]; at: number | null }): void {
    // The protocol repeats what is lost, also if a send fails.
    for (const bytes of step.send) this.#socket.send(bytes, () => {});
    for (const event of step.events) {
      // The server can have lost the session, for example after a restart.
      if (event.kind === 'timeout') this.#socket.reset?.();
      this.#listeners.get(event.id)?.(event);
    }
    clearTimeout(this.#timer);
    if (step.at === null || step.at === undefined) return;
    this.#timer = setTimeout(() => this.#step(this.#client.call('poll', now())), Math.max(step.at - now(), 1));
  }
}

function blockOf(m: PlainMessage): { num: number; more: boolean; szx: number } | undefined {
  const value = m.options.find(([n]) => n === BLOCK2)?.[1];
  if (!value) return undefined;
  const n = value.reduce((sum, b) => sum * 256 + b, 0);
  const szx = n & 7;
  if (value.length > 3 || szx === 7) throw new RequestError('invalid');
  return { num: n >> 4, more: (n & 8) !== 0, szx };
}

const tagOf = (m: PlainMessage) => m.options.find(([n]) => n === ETAG)?.[1].join();
const sameTag = (a: PlainMessage, b: PlainMessage) => a.code === b.code && tagOf(a) === tagOf(b);

/** The options of the body that was complete, and the Observe option of the notification. */
const joined = (first: PlainMessage, head: PlainMessage): Option[] => [
  ...head.options.filter(([n]) => n !== BLOCK2 && n !== OBSERVE),
  ...first.options.filter(([n]) => n === OBSERVE),
];
