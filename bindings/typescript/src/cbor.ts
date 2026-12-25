import { call, callExactly } from './values.js';

const TAG = Symbol.for('coap-verified.tag');

/** A tagged value, for example `tag(1, 1_800_000_000)` for a time. */
export interface Tag {
  readonly [TAG]: number | bigint;
  readonly value: CborValue;
}

/**
 * Numbers above 2^53 are a `bigint`. A map with only text keys is an object without a prototype,
 * and each other map is a `Map`.
 */
export type CborValue =
  | null
  | undefined
  | boolean
  | number
  | bigint
  | string
  | Uint8Array
  | Tag
  | CborValue[]
  | Map<CborValue, CborValue>
  | { [key: string]: CborValue };

export const tag = (number: number | bigint, value: CborValue): Tag => ({ [TAG]: number, value });

/** The number of a tag, or `undefined` for each other value. */
export const tagOf = (value: unknown): number | bigint | undefined =>
  typeof value === 'object' && value !== null ? (value as Partial<Tag>)[TAG] : undefined;

/**
 * Reads one CBOR value (RFC 8949). It refuses more than 16 levels, two equal keys in one map, and
 * bytes after the end. Throws a `ContentError`.
 */
export const decode = (bytes: Uint8Array): CborValue => call('cbor.decode', bytes);

export const encode = (value: CborValue): Uint8Array => callExactly('cbor.encode', [value]);
