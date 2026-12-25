// A device that sends CoAP with OSCORE over a WebSocket. The core writes datagrams, so this changes
// the first bytes: a WebSocket message has no type and no message ID (RFC 8323 section 4.2).
import { decode, encode } from 'coap-verified';
import { OscoreKeys } from '../wasm/init.node.js';

const [OBSERVE, PATH, BLOCK2] = [6, 11, 23];
const toSocket = (b) => Buffer.concat([Buffer.of(b[0] & 15, b[1]), b.subarray(4)]);
const toDatagram = (b) => Buffer.concat([Buffer.of(0x50 | (b[0] & 15), b[1], 0, 0), b.subarray(2)]);

export function wsDevice(name, secret) {
  const keys = new OscoreKeys(secret, new Uint8Array(), Buffer.from(name), Uint8Array.of(0x53), undefined);
  let id = 0;
  const make = (code, path, options = [], payload = '') => {
    const token = Uint8Array.of(++id >> 8, id & 255);
    const r = keys.request(encode({ code, messageId: id, token, options: [...options, [PATH, Buffer.from(path)]], payload: Buffer.from(payload) }));
    return { ...r, bytes: toSocket(Buffer.from(r.bytes)), token: Buffer.from(token).toString('hex') };
  };
  return {
    observe: (path) => make('0.01', path, [[OBSERVE, new Uint8Array()]]),
    get: (path) => make('0.01', path),
    put: (path, payload) => make('0.03', path, [], payload),
    read(request, frame) {
      const outer = toDatagram(Buffer.from(frame));
      const m = decode(keys.response(request.binding, outer));
      const has = (n) => m.options.some(([k]) => k === n);
      return { code: m.code, text: Buffer.from(m.payload).toString(), observe: has(OBSERVE), block2: has(BLOCK2) };
    },
    tokenOf: (frame) => Buffer.from(frame).subarray(2, 2 + (frame[0] & 15)).toString('hex'),
  };
}
