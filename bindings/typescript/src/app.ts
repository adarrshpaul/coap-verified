import * as core from '#wasm';
import { ContentError } from './values.js';
import { ContentFormat, parseCode, uint, type Method, type Option } from './message.js';

const METHODS = ['', 'GET', 'POST', 'PUT', 'DELETE', 'FETCH', 'PATCH', 'IPATCH'] as const;
const OBSERVE = 6;
const CONTENT_FORMAT = 12;
const MAX_HTTP_BODY = 2 * 1024 * 1024;
const HTTP = 1;
const WEBSOCKET = 2;

/** The shape that the Rust core returns for a request. */
export interface RawRequest {
  kind: 'request';
  method: number;
  path: string[];
  query: string[];
  options: Option[];
  payload: Uint8Array;
  token?: Uint8Array;
}

/** The address that a datagram came from. */
export interface Sender {
  /** With the zone, if it is link-local: `fe80::1%en0`. */
  address: string;
  port: number;
  /** With DTLS: a name for the session, which stays the same if the device gets a new address. */
  session?: string;
}

/** An open observation. */
export interface Observed {
  raw: RawRequest;
  from: Sender;
  identity?: string;
}

/** What a server can do for an app that sends notifications by itself. */
export interface Host {
  observers(): Observed[];
  send(to: Observed, response: CoapResponse): void;
}

type Decision =
  | RawRequest
  | { kind: 'reply'; bytes: Uint8Array }
  | { kind: 'ignore' }
  | { kind: 'close' };

export class CoapRequest {
  readonly method: Method;
  /** Decoded path segments. A segment can contain `/`. */
  readonly segments: readonly string[];
  readonly query: Readonly<Record<string, string>>;
  readonly options: readonly Option[];
  readonly payload: Uint8Array;

  constructor(
    raw: RawRequest,
    readonly params: Readonly<Record<string, string>>,
    /**
     * The device name that `serveDtls` or coap-gateway verified. From a gateway it is set only if the
     * app has a `token`, because without a token any caller could send a false name.
     */
    readonly identity?: string,
    /** With `SecureApp`: the same for each repetition of this request, on all servers. */
    readonly id?: string,
  ) {
    this.method = METHODS[raw.method] as Method;
    this.segments = raw.path;
    this.options = raw.options;
    this.payload = raw.payload;
    const query: Record<string, string> = Object.create(null);
    for (const item of raw.query) {
      const at = item.indexOf('=');
      query[at < 0 ? item : item.slice(0, at)] = at < 0 ? '' : item.slice(at + 1);
    }
    this.query = query;
  }

  get path(): string {
    return `/${this.segments.join('/')}`;
  }

  get contentFormat(): number | undefined {
    return this.option(CONTENT_FORMAT)?.reduce((n, b) => n * 256 + b, 0);
  }

  option(number: number): Uint8Array | undefined {
    return this.options.find(([n]) => n === number)?.[1];
  }

  /** If the payload is not UTF-8, the client gets 4.00 (Bad Request). */
  text(): string {
    try {
      return new TextDecoder('utf-8', { fatal: true }).decode(this.payload);
    } catch {
      throw new ContentError('the payload is not UTF-8', '4.00');
    }
  }

  /** If the payload is not JSON, the client gets 4.00 (Bad Request). */
  json(): unknown {
    try {
      return JSON.parse(this.text());
    } catch {
      throw new ContentError('the payload is not JSON', '4.00');
    }
  }
}

export interface ResponseInit {
  /** For example `2.05` or `4.04`. */
  code?: string;
  contentFormat?: number;
  options?: Option[];
}

export class CoapResponse {
  readonly code: string;
  readonly options: Option[];
  readonly payload: Uint8Array;

  constructor(body?: string | Uint8Array | null, init: ResponseInit = {}) {
    this.payload = typeof body === 'string' ? new TextEncoder().encode(body) : (body ?? new Uint8Array());
    this.code = init.code ?? '2.05';
    if (!/^[245]/.test(this.code)) throw new TypeError(`not a response code: ${this.code}`);
    parseCode(this.code);
    this.options = [...(init.options ?? [])];
    if (init.contentFormat !== undefined) {
      this.options.push([CONTENT_FORMAT, uint(init.contentFormat)]);
    }
  }

  text(): string {
    return new TextDecoder().decode(this.payload);
  }

  json(): unknown {
    return JSON.parse(this.text());
  }
}

/** A string is sent as text, bytes as octet-stream, and other values as JSON. */
export type Result = CoapResponse | string | Uint8Array | object | null | undefined | void;
export type Handler = (request: CoapRequest) => Result | Promise<Result>;

/** Link attributes (RFC 6690). `true` gives an attribute without a value, such as `obs`. */
export type Attributes = Record<string, string | true>;

interface Route {
  method: Method;
  pattern: string[];
  handler: Handler;
  attributes: Attributes;
}

export interface CoapAppOptions {
  /**
   * Called with each request before its handler, also for `/.well-known/core`. Return `true` to
   * permit it. Any other result gives 4.03 (Forbidden), and an exception gives 5.00.
   * `request.identity` is the device name that `serveDtls` or coap-gateway verified.
   */
  authorize?: (request: CoapRequest) => boolean | Promise<boolean>;
  /** `false` hides the list of resources at `/.well-known/core`. */
  discovery?: boolean;
  /**
   * If set, HTTP and WebSocket callers must send `Authorization: Bearer <token>`.
   * Workers can pass a function to read the secret from `env`. If the function returns
   * nothing, every call is refused. `undefined` is an error, so that a missing secret cannot open
   * the function to everyone: leave the option out if you want no token.
   */
  token?: string | ((env: any) => string | undefined);
  /**
   * Extra critical option numbers that your handlers process, for example 1 (If-Match) and
   * 5 (If-None-Match). Requests with other critical options get 4.02.
   */
  recognize?: number[];
}

/** The parts of a Lambda event that are necessary (function URL, API Gateway 1.0 and 2.0). */
export interface LambdaEvent {
  headers?: Record<string, string | undefined> | null;
  body?: string | null;
  isBase64Encoded?: boolean;
  httpMethod?: string;
  requestContext?: { http?: { method?: string } };
}

export interface LambdaResult {
  statusCode: number;
  headers: Record<string, string>;
  body: string;
  isBase64Encoded: true;
}

const BINARY = { 'content-type': 'application/octet-stream' };

function match(pattern: string[], path: string[]): Record<string, string> | undefined {
  if (pattern.length !== path.length) return undefined;
  const params: Record<string, string> = Object.create(null);
  for (const [i, want] of pattern.entries()) {
    if (want.startsWith(':')) params[want.slice(1)] = path[i]!;
    else if (want !== path[i]) return undefined;
  }
  return params;
}

function toResponse(result: Result, method: Method): CoapResponse {
  if (result instanceof CoapResponse) return result;
  const code = method === 'GET' || method === 'FETCH' ? '2.05' : method === 'DELETE' ? '2.02' : '2.04';
  if (result === undefined || result === null) return new CoapResponse(null, { code });
  if (typeof result === 'string') {
    return new CoapResponse(result, { code, contentFormat: ContentFormat.Text });
  }
  if (result instanceof Uint8Array) {
    return new CoapResponse(result, { code, contentFormat: ContentFormat.OctetStream });
  }
  return new CoapResponse(JSON.stringify(result), { code, contentFormat: ContentFormat.Json });
}

/** Throws for a response that the core cannot write, so that the client gets a 5.00. */
function checked(r: CoapResponse): CoapResponse {
  parseCode(r.code);
  for (const [number, value] of r.options) {
    if (!Number.isInteger(number) || number < 0 || number > 65535 || !(value instanceof Uint8Array)) {
      throw new TypeError(`invalid option ${number}`);
    }
  }
  return r;
}

async function* chunksOf(body: ReadableStream<Uint8Array> | null): AsyncGenerator<Uint8Array> {
  const reader = body?.getReader();
  try {
    for (let r; reader && !(r = await reader.read()).done; ) yield r.value;
  } finally {
    // The rest of a body that is too large.
    await reader?.cancel();
  }
}

/** Joins the chunks. `undefined`: more than the limit. */
async function limited(chunks: AsyncIterable<Uint8Array>): Promise<Uint8Array | undefined> {
  const all: Uint8Array[] = [];
  let size = 0;
  for await (const chunk of chunks) {
    size += chunk.length;
    if (size > MAX_HTTP_BODY) return undefined;
    all.push(chunk);
  }
  const body = new Uint8Array(size);
  all.reduce((at, chunk) => (body.set(chunk, at), at + chunk.length), 0);
  return body;
}

/** Compares in a time that does not depend on the position of the first difference. */
function sameSecret(a: string, b: string): boolean {
  const [x, y] = [new TextEncoder().encode(a), new TextEncoder().encode(b)];
  let diff = x.length ^ y.length;
  for (let i = 0; i < x.length; i++) diff |= x[i]! ^ (y[i % y.length] ?? 0);
  return diff === 0;
}

/**
 * Routes CoAP requests to functions, on any platform:
 *
 * - Cloudflare Workers, Deno, Bun: `export default { fetch: app.fetch }`
 * - AWS Lambda: `export const handler = app.lambda`
 * - Azure Functions v4: `app.http('coap', { methods: ['POST'], handler: coap.azure })`
 * - Cloud Run, Express, node:http: `createServer(app.node)`
 * - UDP: `serveUdp(app)` from `coap-verified/udp`
 */
export class CoapApp {
  readonly recognize: Uint16Array;
  /** The app refuses requests that are not encrypted from end to end. */
  readonly encrypted: boolean = false;
  readonly #token: CoapAppOptions['token'];
  readonly #authorize: CoapAppOptions['authorize'];
  readonly #discovery: boolean;
  readonly #routes: Route[] = [];
  /** The servers that this app has now. */
  protected readonly hosts = new Set<Host>();

  constructor(options: CoapAppOptions = {}) {
    if ('token' in options && !options.token) throw new TypeError('token is empty');
    this.#token = options.token;
    this.#authorize = options.authorize;
    this.#discovery = options.discovery ?? true;
    this.recognize = Uint16Array.from(options.recognize ?? []);
  }

  /**
   * `attributes`, such as `{ rt: 'temperature' }`, go to `/.well-known/core`.
   * With `{ obs: true }`, clients of `serveUdp` can observe the resource: call
   * `server.notify(path)` when it changes.
   */
  route(method: Method, path: string, handler: Handler, attributes: Attributes = {}): this {
    const pattern = path.split('/').filter(Boolean);
    this.#routes.push({ method, pattern, handler, attributes });
    return this;
  }

  get(path: string, handler: Handler, attributes?: Attributes): this {
    return this.route('GET', path, handler, attributes);
  }

  post(path: string, handler: Handler, attributes?: Attributes): this {
    return this.route('POST', path, handler, attributes);
  }

  put(path: string, handler: Handler, attributes?: Attributes): this {
    return this.route('PUT', path, handler, attributes);
  }

  delete(path: string, handler: Handler, attributes?: Attributes): this {
    return this.route('DELETE', path, handler, attributes);
  }

  #links(): CoapResponse {
    const links = new Map<string, Attributes>();
    for (const { pattern, attributes } of this.#routes) {
      if (pattern.some((s) => s.startsWith(':'))) continue;
      const path = `/${pattern.map(encodeURIComponent).join('/')}`;
      const all = links.get(path) ?? {};
      links.set(path, all);
      for (const [k, v] of Object.entries(attributes)) {
        if (v !== true && /["\\]/.test(v)) continue;
        // Each one only one time, and these are lists (RFC 6690 section 3).
        const old = all[k];
        const list = ['rt', 'if', 'ct'].includes(k) && typeof old === 'string' && typeof v === 'string';
        all[k] = list ? [...new Set([...old.split(' '), ...v.split(' ')])].join(' ') : (old ?? v);
      }
    }
    const text = (all: Attributes) => Object.entries(all).map(([k, v]) => (v === true ? `;${k}` : `;${k}="${v}"`));
    const body = [...links].map(([path, all]) => `<${path}>${text(all).join('')}`).join(',');
    return new CoapResponse(body, { contentFormat: ContentFormat.LinkFormat });
  }

  /** Runs the handler for a request that the Rust core accepted. */
  async dispatch(
    raw: RawRequest,
    identity?: string,
    canObserve = false,
    id?: string,
    _from?: Sender,
  ): Promise<CoapResponse> {
    const method = METHODS[raw.method] as Method;
    if (this.#authorize) {
      try {
        const allowed = await this.#authorize(new CoapRequest(raw, {}, identity, id));
        if (allowed !== true) return new CoapResponse(null, { code: '4.03' });
      } catch (error) {
        console.error(`authorize for ${method} /${raw.path.join('/')} failed`, error);
        return new CoapResponse(null, { code: '5.00' });
      }
    }
    let found = false;
    for (const route of this.#routes) {
      const params = match(route.pattern, raw.path);
      if (!params) continue;
      found = true;
      if (route.method !== method) continue;
      try {
        const r = checked(toResponse(await route.handler(new CoapRequest(raw, params, identity, id)), method));
        // The core writes the number, and drops the option if the client did not ask for it.
        const observe = canObserve && route.attributes.obs === true && r.code.startsWith('2');
        return observe ? new CoapResponse(r.payload, { code: r.code, options: [...r.options, [OBSERVE, uint(0)]] }) : r;
      } catch (error) {
        if (error instanceof ContentError) return new CoapResponse(error.message, { code: error.code });
        console.error(`handler for ${method} /${raw.path.join('/')} failed`, error);
        return new CoapResponse(null, { code: '5.00' });
      }
    }
    if (this.#discovery && !found && raw.path.join('/') === '.well-known/core') {
      return method === 'GET' ? this.#links() : new CoapResponse(null, { code: '4.05' });
    }
    return new CoapResponse(null, { code: found ? '4.05' : '4.04' });
  }

  /** A server starts to use this app. Returns the function that ends it. */
  attach(host: Host): () => void {
    this.hosts.add(host);
    return () => void this.hosts.delete(host);
  }

  /** The new state for an observer, if it observes `path`. */
  async changed({ raw, identity, from }: Observed, path: string[]): Promise<CoapResponse | undefined> {
    const same = raw.path.length === path.length && raw.path.every((s, i) => s === path[i]);
    return same ? this.dispatch(raw, identity, true, undefined, from) : undefined;
  }

  async #answer(message: Uint8Array, mode: number, identity?: string): Promise<Uint8Array | 'close' | undefined> {
    const decision = core.accept(message, mode, this.recognize) as Decision;
    if (decision.kind === 'reply') return decision.bytes;
    if (decision.kind === 'close') return 'close';
    if (decision.kind === 'ignore') return undefined;
    const r = await this.dispatch(decision, identity).catch((error) => {
      // HTTP has its own answer for this. The client of a WebSocket would wait.
      if (mode !== WEBSOCKET) throw error;
      console.error('CoAP request failed', error);
      return new CoapResponse(null, { code: '5.00' });
    });
    const id = Math.floor(Math.random() * 65536);
    const reply = core.respond(message, mode, this.recognize, parseCode(r.code), r.options, r.payload, id);
    // Empty: the client asked for no response (RFC 7967).
    return reply.length > 0 ? reply : undefined;
  }

  /**
   * Answers one datagram. Returns `undefined` if CoAP requires silence.
   * This keeps no state: use `serveUdp` or coap-gateway for real UDP clients.
   */
  async handle(message: Uint8Array): Promise<Uint8Array | undefined> {
    return (await this.#answer(message, 0)) as Uint8Array | undefined;
  }

  #allowed(authorization: string | null | undefined, env: unknown): boolean {
    if (this.#token === undefined) return true;
    const token = typeof this.#token === 'function' ? this.#token(env) : this.#token;
    return Boolean(token) && sameSecret(authorization ?? '', `Bearer ${token}`);
  }

  async #http(
    method: string | undefined,
    header: (name: string) => string | null | undefined,
    read: () => Uint8Array | Promise<Uint8Array | undefined>,
    env?: unknown,
  ): Promise<{ status: number; body: Uint8Array }> {
    const empty = new Uint8Array();
    if (!this.#allowed(header('authorization'), env)) return { status: 401, body: empty };
    if (method !== 'POST') return { status: 405, body: empty };
    if (Number(header('content-length')) > MAX_HTTP_BODY) return { status: 413, body: empty };
    const message = await read();
    if (!message || message.length > MAX_HTTP_BODY) return { status: 413, body: empty };
    const identity = this.#token === undefined ? undefined : header('coap-identity') || undefined;
    const reply = await this.#answer(message, HTTP, identity);
    return reply instanceof Uint8Array ? { status: 200, body: reply } : { status: 204, body: empty };
  }

  /** Workers, Deno and Bun. On Workers it also accepts CoAP over WebSockets (RFC 8323). */
  readonly fetch = async (request: Request, env?: unknown): Promise<Response> => {
    const authorization = request.headers.get('authorization');
    if (request.headers.get('upgrade')?.toLowerCase() === 'websocket') {
      return this.upgrade(request, this.#allowed(authorization, env));
    }
    const read = () => limited(chunksOf(request.body));
    const { status, body } = await this.#http(request.method, (name) => request.headers.get(name), read, env);
    return new Response(status === 200 ? (body as BodyInit) : null, { status, headers: BINARY });
  };

  /** `allowed`: the caller has the token, or the app needs none. */
  protected async upgrade(request: Request, allowed: boolean): Promise<Response> {
    if (!allowed) return new Response(null, { status: 401 });
    const Pair = (globalThis as any).WebSocketPair;
    const protocols = request.headers.get('sec-websocket-protocol')?.split(',') ?? [];
    if (!Pair) return new Response('WebSockets need Cloudflare Workers', { status: 501 });
    if (!protocols.some((p) => p.trim() === 'coap')) {
      return new Response('the subprotocol must be "coap"', { status: 400 });
    }
    const { 0: client, 1: server } = new Pair();
    server.binaryType = 'arraybuffer';
    server.accept();
    server.send(core.ws_hello());
    server.addEventListener('message', async (event: MessageEvent) => {
      if (typeof event.data === 'string') return server.close(1003, 'binary messages only');
      try {
        const reply = await this.#answer(new Uint8Array(event.data), WEBSOCKET);
        if (reply === 'close') server.close(1000);
        else if (reply) server.send(reply);
      } catch (error) {
        console.error('WebSocket reply failed', error);
      }
    });
    return new Response(null, {
      status: 101,
      headers: { 'sec-websocket-protocol': 'coap' },
      webSocket: client,
    } as globalThis.ResponseInit);
  }

  readonly lambda = async (event: LambdaEvent): Promise<LambdaResult> => {
    const headers = Object.entries(event.headers ?? {});
    const header = (name: string) => headers.find(([k]) => k.toLowerCase() === name)?.[1];
    const method = event.requestContext?.http?.method ?? event.httpMethod;
    const encoding = event.isBase64Encoded ? 'base64' : 'utf8';
    const read = () => new Uint8Array(Buffer.from(event.body ?? '', encoding));
    const { status, body } = await this.#http(method, header, read);
    return {
      statusCode: status,
      headers: BINARY,
      body: Buffer.from(body).toString('base64'),
      isBase64Encoded: true,
    };
  };

  /** Handler for the Azure Functions v4 programming model. */
  readonly azure = async (request: {
    method: string;
    headers: { get(name: string): string | null };
    arrayBuffer(): Promise<ArrayBuffer>;
  }): Promise<{ status: number; headers: Record<string, string>; body: Uint8Array }> => {
    const read = async () => new Uint8Array(await request.arrayBuffer());
    const reply = await this.#http(request.method, (name) => request.headers.get(name), read);
    return { ...reply, headers: BINARY };
  };

  /** Listener for `node:http`, Express and the Google functions-framework. */
  readonly node = async (
    request: AsyncIterable<Uint8Array> & {
      method?: string | undefined;
      headers: Record<string, string | string[] | undefined>;
      rawBody?: Uint8Array;
    },
    response: {
      writeHead(status: number, headers: Record<string, string>): unknown;
      end(body?: Uint8Array): unknown;
    },
  ): Promise<void> => {
    const read = async () => {
      // functions-framework reads the stream first and keeps the bytes here.
      if (request.rawBody) return new Uint8Array(request.rawBody);
      return limited(request);
    };
    const header = (name: string) => {
      const value = request.headers[name];
      return typeof value === 'string' ? value : undefined;
    };
    let reply: { status: number; body: Uint8Array };
    try {
      reply = await this.#http(request.method, header, read);
    } catch (error) {
      console.error('HTTP request failed', error);
      reply = { status: 400, body: new Uint8Array() };
    }
    response.writeHead(reply.status, BINARY);
    response.end(reply.body);
  };
}
