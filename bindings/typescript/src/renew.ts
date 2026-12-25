import type { CoapApp, RawRequest } from './app.js';
import { SealedApp, type Opened, type PlainMessage } from './sealed.js';
import { senderOf, type DeviceKeys } from './secure.js';
import { Handle, random } from './values.js';

export interface RenewOptions {
  /** Finds the keys for an ID, as in `SecureApp`. It runs for each request. */
  keys: (kid: Uint8Array) => DeviceKeys | undefined | Promise<DeviceKeys | undefined>;
}

const same = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((x, i) => x === b[i]);

/**
 * OSCORE without a store (RFC 8613 Appendix B.2): both sides make new keys from the master secret
 * after each restart, with one more exchange. Use it for one server process. For many servers or
 * cloud functions, use `SecureApp`.
 */
export class RenewApp extends SealedApp {
  readonly #keys: RenewOptions['keys'];
  readonly #devices = new Map<string, { keys: DeviceKeys; server: Handle }>();

  constructor(app: CoapApp, options: RenewOptions) {
    super(app);
    this.#keys = options.keys;
  }

  protected override async open(raw: RawRequest): Promise<Opened | { response: PlainMessage }> {
    const refuse = (text: string) => ({
      response: { code: 0x81, options: [], payload: new TextEncoder().encode(text) },
    });
    const kid = senderOf(raw)?.kid;
    if (!kid) return refuse('use OSCORE');
    const keys = await this.#keys(kid);
    const name = kid.join();
    let device = this.#devices.get(name);
    if (!keys || (device && !sameKeys(device.keys, keys))) {
      // An open observation holds the old object, and gets a 4.01.
      this.#devices.delete(name);
      device = undefined;
    }
    if (!keys) return refuse('Security context not found');
    if (!device) {
      const { masterSecret, masterSalt = new Uint8Array(), serverId = Uint8Array.of(0x53), algorithm } = keys;
      const server = new Handle('renew.server', masterSecret, masterSalt, serverId, kid, random(32), algorithm);
      this.#devices.set(name, (device = { keys, server }));
    }
    const { server } = device;
    const request = { method: raw.method, options: raw.options, payload: raw.payload };
    const r = server.call('open', request, [...this.inside], random(8));
    if (r.refusal) return { response: r.refusal };
    return {
      request: r.request,
      client: keys.name,
      seal: (answer) =>
        this.#devices.get(name)?.server === server ? (server.call('seal', r.id, answer) ?? undefined) : undefined,
      forget: () => server.call('forget', r.id),
    };
  }

  /** Forgets the keys of a device in memory, and ends its observations. */
  async forget(kid: Uint8Array): Promise<void> {
    if (this.#devices.delete(kid.join())) await this.refresh();
  }
}

const DEFAULT = 'AES-CCM-16-64-128';

function sameKeys(a: DeviceKeys, b: DeviceKeys): boolean {
  const none = new Uint8Array();
  const id = Uint8Array.of(0x53);
  return (
    same(a.masterSecret, b.masterSecret) &&
    same(a.masterSalt ?? none, b.masterSalt ?? none) &&
    same(a.serverId ?? id, b.serverId ?? id) &&
    (a.algorithm ?? DEFAULT) === (b.algorithm ?? DEFAULT)
  );
}
