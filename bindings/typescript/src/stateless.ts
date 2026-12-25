import { Handle } from './values.js';

/**
 * Keeps the state of an open request in its token and not in memory (RFC 8974), for gateways with
 * very many open requests. The state is encrypted, and it belongs to one server address.
 */
export class Tokens {
  readonly #handle: Handle;

  /** `key`: 16 random bytes. A token is not valid after `maxAge`, in the unit of `now`. */
  constructor(key: Uint8Array, maxAge: number) {
    this.#handle = new Handle('tokens', key, maxAge);
  }

  /** The token for a request to `server`. `undefined` if the state is too long. */
  seal(server: Uint8Array, state: Uint8Array, now: number): Uint8Array | undefined {
    return this.#handle.call('seal', server, state, now) ?? undefined;
  }

  /** The state. `undefined` if the token is false, too old, or from a different server. */
  open(server: Uint8Array, token: Uint8Array, now: number): Uint8Array | undefined {
    return this.#handle.call('open', server, token, now) ?? undefined;
  }

  free(): void {
    this.#handle.free();
  }
}
