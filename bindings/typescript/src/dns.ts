import { CoapResponse, type Handler } from './app.js';
import type { CoapClient } from './client.js';
import { parseCode } from './message.js';
import { call, random } from './values.js';

/** Content-Format of a DNS message (RFC 9953). */
export const DNS_MESSAGE = 553;

/** Sends one DNS message to a DNS server. It has the ID 0, as DNS over HTTPS wants it. */
export type Resolver = (query: Uint8Array) => Promise<Uint8Array>;

const TYPES = { A: 1, AAAA: 28 };
const SERVFAIL = new Uint8Array();

/** A question for one name, as bytes. `type` is `A`, `AAAA` or a number. */
export const query = (name: string, type: keyof typeof TYPES | number = 'AAAA'): Uint8Array =>
  call('dns.query', name, typeof type === 'number' ? type : TYPES[type]);

/**
 * Asks a DNS server over CoAP. The resource is `/`, or the path that you give. Returns the DNS
 * message with the correct times, or `undefined` if the answer is not one for this question.
 */
export async function ask(client: CoapClient, query: Uint8Array, path = '/'): Promise<Uint8Array | undefined> {
  const m = call('dns.request', query);
  const r = await client.request('FETCH', path, { payload: m.payload, options: m.options });
  return call('dns.answer', query, { code: parseCode(r.code), options: r.options, payload: r.payload }) ?? undefined;
}

/**
 * A handler that answers DNS questions: `app.route('FETCH', '/', handler(resolver))`.
 *
 * If the resolver fails, the client gets the DNS answer SERVFAIL. At most `maxOpen` questions run
 * at the same time, and the next one gets 5.03. Default: 1,000.
 */
export function handler(resolver: Resolver, { maxOpen = 1000 } = {}): Handler {
  let open = 0;
  return async (request) => {
    const plain = (r: any) => new CoapResponse(r.payload, { code: codeText(r.code), options: r.options });
    const asked = call('dns.question', { method: 5, options: request.options, payload: request.payload });
    if (asked.response) return plain(asked.response);
    if (open >= maxOpen) return new CoapResponse(null, { code: '5.03' });
    open++;
    try {
      const answer = await resolver(asked.query).catch((error) => {
        console.error('DNS question failed', error);
        return SERVFAIL;
      });
      return plain(call('dns.response', asked.query, answer));
    } finally {
      open--;
    }
  };
}

const codeText = (code: number) => `${code >> 5}.${String(code & 31).padStart(2, '0')}`;

/** Uses a DNS server over HTTPS (RFC 8484). It works in cloud functions and Workers too. */
export function httpsResolver(url: string, timeoutMs = 5000): Resolver {
  return async (query) => {
    const type = 'application/dns-message';
    const r = await fetch(url, {
      method: 'POST',
      headers: { 'content-type': type, accept: type },
      body: query as Uint8Array<ArrayBuffer>,
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!r.ok) throw new Error(`the DNS server answers with status ${r.status}`);
    return new Uint8Array(await r.arrayBuffer());
  };
}

/**
 * Uses a DNS server over UDP, in Node. Each question has its own port and a random ID, so that an
 * attacker who sends false answers must guess both.
 */
export function udpResolver(address: string, port = 53, timeoutMs = 5000): Resolver {
  return async (query) => {
    const { createSocket } = await import('node:dgram');
    const socket = createSocket(address.includes(':') ? 'udp6' : 'udp4');
    const sent = Uint8Array.from(query);
    sent.set(random(2));
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      return await new Promise<Uint8Array>((resolve, reject) => {
        timer = setTimeout(() => reject(new Error('no answer from the DNS server')), timeoutMs);
        socket.on('error', reject);
        socket.on('message', (bytes) => {
          if (bytes[0] === sent[0] && bytes[1] === sent[1]) resolve(Uint8Array.from(bytes));
        });
        // The system then drops datagrams from each other address.
        socket.connect(port, address, () => socket.send(sent));
      });
    } finally {
      clearTimeout(timer);
      socket.close();
    }
  };
}
