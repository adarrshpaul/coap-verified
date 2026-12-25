import { CoapResponse } from './app.js';
import type { CborValue } from './cbor.js';
import { parseCode } from './message.js';
import { call, fromCore, toCore } from './values.js';

/** Content-Format of a problem (RFC 9290). */
export const PROBLEM = 257;

export type Text = string | { text: string; language?: string; rightToLeft?: boolean };

/** Says what is wrong in a form that programs can read (RFC 9290). */
export interface Problem {
  title?: Text;
  detail?: Text;
  /** The address of this one occurrence. */
  instance?: string;
  /** For example `4.04`. */
  responseCode?: string;
  baseUri?: string;
  baseLanguage?: string;
  baseRightToLeft?: boolean;
  /** Numbers of critical options that the server does not know. */
  unprocessedOptions?: number[];
  /** Your own entries. */
  more?: [key: CborValue, value: CborValue][];
}

const text = <T>(t: T, change: (o: object) => unknown) => (typeof t === 'object' && t ? change(t) : t);

export function parse(bytes: Uint8Array): Problem {
  const p = fromCore<any>(call('problem.parse', bytes));
  for (const key of ['title', 'detail']) if (key in p) p[key] = text(p[key], fromCore);
  const code = p.responseCode;
  if (code !== undefined) p.responseCode = `${code >> 5}.${String(code & 31).padStart(2, '0')}`;
  return p;
}

export function write(problem: Problem): Uint8Array {
  return call('problem.write', {
    ...toCore(problem),
    title: text(problem.title, toCore),
    detail: text(problem.detail, toCore),
    response_code: problem.responseCode === undefined ? undefined : parseCode(problem.responseCode),
  });
}

/** An error response with this problem, for example `response('4.04', { title: 'no such lamp' })`. */
export const response = (code: string, problem: Problem): CoapResponse =>
  new CoapResponse(write(problem), { code, contentFormat: PROBLEM });
