import { call } from './values.js';

/** Content-Format of a body with parts (RFC 8710). */
export const MULTIPART = 62;

/** `null` says that there is no such part, for example because the resource has no value now. */
export type Part = [contentFormat: number, body: Uint8Array | null];

export const parse = (bytes: Uint8Array): Part[] => call('multipart.parse', bytes);
export const write = (parts: Part[]): Uint8Array => call('multipart.write', parts);
