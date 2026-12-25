import { CoapResponse, type CoapApp, type Host, type RawRequest } from './app.js';
import { OSCORE, SealedApp, toCoap, type Opened, type PlainMessage } from './sealed.js';
import { call, fromCore, Handle, random, toCore } from './values.js';

/** Content-Format of messages with and about tokens, and of a list of revoked ones. */
export const ACE_CBOR = 19;
export const ACE_REVOKED = 262;

/**
 * Paths and the methods that are permitted there, for example `{ '/lamp': ['GET', 'PUT'] }`.
 * `created:DELETE` permits DELETE only for resources that the same client made below the path.
 */
export type Rights = { [path: string]: string[] };

/** The secret for one client and one device. `id` is a name for it, different for each secret. */
export interface TokenSecret {
  id: Uint8Array;
  /** 16 random bytes or more. */
  secret: Uint8Array;
}

/** What a token says (RFC 9200). Times are in seconds since 1970. */
export interface Claims {
  issuer?: string;
  /** The name of the device. */
  audience?: string;
  expires: number;
  notBefore?: number;
  issued?: number;
  id?: Uint8Array;
  rights: Rights;
  /** For a new login. Either this or `known` is necessary. */
  key?: TokenSecret;
  /** New rights for the login with the secret of this ID. */
  known?: Uint8Array;
}

/** Makes an encrypted token. `deviceKey`: 16 bytes that only the authorization server and the device know. */
export const issueToken = (deviceKey: Uint8Array, claims: Claims): Uint8Array =>
  call('ace.issue', deviceKey, toCore(claims), random(13));

/** Reads a token. It checks the encryption, but not the times and the names. */
export const readToken = (deviceKey: Uint8Array, token: Uint8Array): Claims => {
  const claims = fromCore<Claims>(call('ace.read', deviceKey, token));
  return { ...claims, rights: { ...claims.rights }, ...(claims.key && { key: { ...claims.key } }) };
};

/** How a list of revoked tokens names a token (RFC 9770). */
export const tokenHash = (token: Uint8Array): Uint8Array => call('ace.hash', token);
export const writeRevoked = (hashes: Uint8Array[]): Uint8Array => call('ace.write_revoked', hashes);
export const readRevoked = (bytes: Uint8Array): Uint8Array[] => call('ace.read_revoked', bytes);

/** What a client sends to the authorization server. */
export interface TokenRequest {
  audience?: string;
  rights?: Rights;
  /** The ID of a secret that the client has: it wants new rights for the same login. */
  known?: Uint8Array;
}

export const readTokenRequest = (bytes: Uint8Array): TokenRequest => call('ace.parse_request', bytes);
export const writeTokenRequest = (request: TokenRequest): Uint8Array => call('ace.write_request', request);

const ERRORS = { invalid_request: 1, invalid_client: 2, invalid_grant: 3, unauthorized_client: 4, unsupported_grant_type: 5, invalid_scope: 6 };

/** The answer of the authorization server to a client that gets no token (RFC 9200, table 3). */
export const refuseToken = (error: keyof typeof ERRORS): CoapResponse => toCoap(call('ace.refusal', ERRORS[error]));

/** The answer with a token. It contains the secret, so send it only through encryption. */
export const grantToken = (grant: { token: Uint8Array; seconds?: number; key?: TokenSecret }): CoapResponse =>
  toCoap(call('ace.grant', grant));

/** Those of the `wanted` rights that `permitted` also has. */
export const commonRights = (wanted: Rights, permitted: Rights): Rights => ({ ...call('ace.only', wanted, permitted) });

export interface TokenAppOptions {
  /** The key that this device shares with the authorization server: 16 random bytes. */
  key: Uint8Array;
  /** The name of this device in the tokens. */
  audience: string;
  /** If you set it, a token of another authorization server is refused. */
  issuer?: string;
  /** Tells a client without a token where to get one, for example `coaps://as.example/token`. */
  tokenAddress?: string;
  /** What each client with a token can do, in addition to the rights in its token. */
  public?: Rights;
  /** Default 100. */
  maxLogins?: number;
  /** Default 1,000. */
  maxRevoked?: number;
}

/**
 * An app for clients with an access token (RFC 9200 and RFC 9203). A client sends its token to
 * `/authz-info`, and then all is encrypted from end to end. The class checks the rights before each
 * handler. In a handler, `request.identity` is a name for the login: a new login has a new name.
 *
 * The logins are in the memory of this process, so use it for a server and not for cloud
 * functions. After a restart, each client sends its token again. The clock must be correct.
 */
export class TokenApp extends SealedApp {
  readonly #guard: Handle;
  #timer: ReturnType<typeof setTimeout> | undefined;

  constructor(app: CoapApp, { key, ...settings }: TokenAppOptions) {
    super(app);
    this.#guard = new Handle('guard', key, toCore(settings));
  }

  protected override async open(raw: RawRequest): Promise<Opened | { response: PlainMessage }> {
    const encrypted = raw.options.some(([n]) => n === OSCORE);
    const request = { method: raw.method, options: raw.options, payload: raw.payload };
    if (!encrypted && raw.path.length === 1 && raw.path[0] === 'authz-info') {
      const response = this.#guard.call('login', request, random(8), unix());
      this.#schedule();
      return { response };
    }
    const r = this.#guard.call('open', request, [...this.inside], unix());
    this.#schedule();
    if (r.refusal) return { response: r.refusal };
    return {
      request: r.request,
      client: r.client,
      seal: (answer) => this.#guard.call('seal', r.id, answer, unix()),
      forget: () => this.#guard.call('forget', r.id),
    };
  }

  /**
   * Ends the logins with these tokens and refuses the tokens from now on. The hashes come from the
   * authorization server, see `readRevoked`.
   */
  async revoke(hashes: Uint8Array[]): Promise<void> {
    if (this.#guard.call('revoke', hashes)) await this.refresh();
  }

  override attach(host: Host): () => void {
    const leave = super.attach(host);
    this.#schedule();
    return () => {
      leave();
      if (this.hosts.size === 0) clearTimeout(this.#timer);
    };
  }

  /** The end of a token also ends the observations. */
  #schedule(): void {
    clearTimeout(this.#timer);
    const at: number | null = this.hosts.size ? this.#guard.call('deadline') : null;
    if (at === null) return;
    // A timer cannot be longer than 24 days.
    const wait = Math.min(Math.max(at * 1000 - Date.now(), 0) + 50, 2 ** 31 - 1);
    this.#timer = setTimeout(() => {
      const ended = this.#guard.call('poll', unix());
      this.#schedule();
      if (ended) this.refresh().catch((error) => console.error('CoAP notification failed', error));
    }, wait);
    (this.#timer as { unref?: () => void }).unref?.();
  }
}

const unix = () => Math.floor(Date.now() / 1000);
