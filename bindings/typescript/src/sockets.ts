import * as core from '#wasm';
import type { RawRequest } from './app.js';
import { type PlainResponse, type SecureApp, senderOf } from './secure.js';

/** Who a connection says it is. Only the encryption of its messages proves that. */
export interface SocketDevice {
  kid: Uint8Array;
  kidContext?: Uint8Array;
}

const WEBSOCKET = 2;
const OSCORE = 9;
const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const bytes = (s: string) => Uint8Array.from(s.match(/../g) ?? [], (x) => parseInt(x, 16));
const same = (a?: Uint8Array, b?: Uint8Array) => (a ? hex(a) : undefined) === (b ? hex(b) : undefined);

/** One name for each device, for a Durable Object or a user ID. */
export function deviceName({ kid, kidContext }: SocketDevice): string {
  return `${kidContext ? hex(kidContext) : 'none'}-${hex(kid)}`;
}

/** The opposite of `deviceName`. */
export function deviceFromName(name: string): SocketDevice | undefined {
  const [context, kid, more] = name.split('-');
  const valid = (s: string | undefined) => s !== undefined && /^([0-9a-f]{2}){0,64}$/.test(s);
  if (more !== undefined || !valid(kid) || (context !== 'none' && !valid(context))) return undefined;
  return { kid: bytes(kid!), ...(context === 'none' ? {} : { kidContext: bytes(context!) }) };
}

/**
 * Reads the device from the address of a WebSocket: `/.well-known/coap?kid=<hex>&context=<hex>`.
 * The server needs it before the first message, to select the object of the device.
 */
export function deviceFromQuery(get: (name: string) => string | null | undefined): SocketDevice | undefined {
  const kid = get('kid');
  if (kid === null || kid === undefined) return undefined;
  return deviceFromName(`${(get('context') ?? 'none').toLowerCase()}-${kid.toLowerCase()}`);
}

/**
 * Answers one WebSocket message (RFC 8323) of a connection that belongs to `device`.
 *
 * `proved` is true if the answer is encrypted, so the device has the keys. Messages of a different
 * device are refused: its numbers are in a different place, and must not be used in two places.
 */
export async function answerSocket(
  app: SecureApp,
  device: SocketDevice,
  connection: string,
  message: Uint8Array,
): Promise<{ reply?: Uint8Array; close?: boolean; proved?: boolean }> {
  const decision = core.accept(message, WEBSOCKET, app.recognize) as
    | { kind: 'reply'; bytes: Uint8Array }
    | { kind: 'ignore' | 'close' }
    | (RawRequest & { kind: 'request'; token: Uint8Array });
  if (decision.kind === 'reply') return { reply: (decision as { bytes: Uint8Array }).bytes };
  if (decision.kind !== 'request') return decision.kind === 'close' ? { close: true } : {};
  const raw = decision as RawRequest & { token: Uint8Array };
  const sender = senderOf(raw);
  if (sender && !(same(sender.kid, device.kid) && same(sender.kidContext, device.kidContext))) {
    return { close: true };
  }
  const r = await app.answer(raw, `${connection} ${hex(raw.token)}`).catch((error): PlainResponse => {
    // For example a store that does not answer. The client would wait.
    console.error('CoAP request failed', error);
    return { code: 0xa0, options: [], payload: new Uint8Array() };
  });
  const id = 0;
  const reply = core.respond(message, WEBSOCKET, app.recognize, r.code, r.options, r.payload, id);
  const proved = r.options.some(([n]) => n === OSCORE);
  return { proved, ...(reply.length > 0 ? { reply } : {}) };
}

/** Splits the `target` of a notification into the connection and the finished message. */
export function socketNotification(target: string, r: PlainResponse): { connection: string; message: Uint8Array } {
  const [connection = '', token = ''] = target.split(' ');
  return { connection, message: core.ws_response(bytes(token), r.code, r.options, r.payload) };
}

/** The connection is closed: ends all observations that use it. */
export function socketClosed(app: SecureApp, { kid, kidContext }: SocketDevice, connection: string): Promise<void> {
  return app.forget(kid, (target) => target.startsWith(`${connection} `), kidContext);
}

export const socketHello = (): Uint8Array => core.ws_hello();
