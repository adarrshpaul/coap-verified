import * as core from '#wasm';

/** Option number and value. */
export type Option = [number: number, value: Uint8Array];

export type Method = 'GET' | 'POST' | 'PUT' | 'DELETE' | 'FETCH' | 'PATCH' | 'IPATCH';

/** Common numbers from the IANA CoAP Content-Formats registry. */
export const ContentFormat = {
  Text: 0,
  LinkFormat: 40,
  Xml: 41,
  OctetStream: 42,
  Json: 50,
  Cbor: 60,
  SenmlJson: 110,
  SenmlCbor: 112,
} as const;

export interface Message {
  type: 'CON' | 'NON' | 'ACK' | 'RST';
  /** For example `0.01` (GET) or `2.05` (Content). */
  code: string;
  messageId: number;
  token: Uint8Array;
  options: Option[];
  payload: Uint8Array;
}

const TYPES = ['CON', 'NON', 'ACK', 'RST'] as const;

export function parseCode(code: string): number {
  const match = /^([0-7])\.([0-2]\d|3[01])$/.exec(code);
  if (!match) throw new TypeError(`not a CoAP code: ${code}`);
  return (Number(match[1]) << 5) | Number(match[2]);
}

/** Reads one CoAP datagram. Throws if it is not valid. */
export function decode(bytes: Uint8Array): Message {
  const m = core.decode(bytes) as Omit<Message, 'type' | 'code'> & { type: number; code: number };
  const code = `${m.code >> 5}.${String(m.code & 31).padStart(2, '0')}`;
  return { ...m, type: TYPES[m.type]!, code };
}

/** Writes one CoAP datagram. Options can be in any order. */
export function encode(message: Partial<Message> & Pick<Message, 'code'>): Uint8Array {
  const { type = 'CON', code, messageId = 0, token, options = [], payload } = message;
  const none = new Uint8Array();
  return core.encode(
    TYPES.indexOf(type),
    parseCode(code),
    messageId,
    token ?? none,
    options,
    payload ?? none,
  );
}

export function uint(value: number): Uint8Array {
  const bytes: number[] = [];
  for (let n = value; n > 0; n = Math.floor(n / 256)) bytes.unshift(n % 256);
  return Uint8Array.from(bytes);
}
