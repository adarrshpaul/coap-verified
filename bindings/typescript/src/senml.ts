import type { CborValue } from './cbor.js';
import { call, fromCore, toCore } from './values.js';

/** One measurement (RFC 8428), with the full name and the full time. */
export interface Record {
  name: string;
  unit?: string;
  value?: number | string | boolean | Uint8Array;
  sum?: number;
  /** Seconds since 1970, or relative to now if it is below 2^28. */
  time?: number;
  updateTime?: number;
  /** Fields that this library does not know. */
  more?: { [label: string]: CborValue };
}

/** Which records a client wants (RFC 8790). */
export interface Selector {
  name: string;
  time?: number;
  unit?: string;
}

/** A record to set, or one to remove. */
export type Change = Record | { remove: Selector };

const record = (r: object) => fromCore<Record>(r);
const change = (c: Change) => ('remove' in c ? c : toCore(c));

/**
 * `contentFormat` is that of the request, for example `ContentFormat.SenmlCbor`. In a handler, a
 * `ContentError` from here becomes the correct response: 4.00, 4.15 or 4.22.
 */
export const parse = (bytes: Uint8Array, contentFormat: number | undefined): Record[] =>
  call('senml.parse', bytes, contentFormat ?? -1).map(record);

export const write = (records: Record[], contentFormat: number): Uint8Array =>
  call('senml.write', records.map(toCore), contentFormat);

/** The records that a FETCH request asks for. `body` and `contentFormat` are of the request. */
export const fetch = (records: Record[], body: Uint8Array, contentFormat: number | undefined): Record[] =>
  call('senml.fetch', records.map(toCore), body, contentFormat ?? -1).map(record);

/** The records after a PATCH or iPATCH request. It applies all changes, or throws. */
export const patch = (records: Record[], body: Uint8Array, contentFormat: number | undefined): Record[] =>
  call('senml.patch', records.map(toCore), body, contentFormat ?? -1).map(record);

/** The body of a FETCH request. `contentFormat`: 320 for JSON, 322 for CBOR. */
export const writeFetch = (wanted: Selector[], contentFormat: number): Uint8Array =>
  call('senml.write_fetch', wanted, contentFormat);

/** The body of a PATCH or iPATCH request. `contentFormat`: 320 for JSON, 322 for CBOR. */
export const writePatch = (changes: Change[], contentFormat: number): Uint8Array =>
  call('senml.write_patch', changes.map(change), contentFormat);
