import * as core from '#wasm';

/**
 * Content from the network that is not valid. If a handler does not catch it, the client gets
 * `code`, for example 4.00 or 4.15, and not 5.00.
 */
export class ContentError extends Error {
  override readonly name = 'ContentError';

  constructor(
    message: string,
    readonly code: string,
  ) {
    super(message);
  }
}

function guarded<T>(run: () => T): T {
  try {
    return run();
  } catch (error) {
    const code = error instanceof Error && 'code' in error ? error.code : undefined;
    throw typeof code === 'string' ? new ContentError((error as Error).message, code) : error;
  }
}

const filled = (args: unknown[]) => args.map((a) => (a === undefined ? null : a));

/** A missing argument is `null`. */
export function call(name: string, ...args: unknown[]): any {
  return callExactly(name, filled(args));
}

export const callExactly = (name: string, args: unknown[]): any => guarded(() => core.call(name, args));

/** One object of the Rust core. */
export class Handle {
  readonly #handle: core.Handle;

  constructor(kind: string, ...args: unknown[]) {
    this.#handle = guarded(() => new core.Handle(kind, filled(args)));
  }

  call(name: string, ...args: unknown[]): any {
    return guarded(() => this.#handle.call(name, filled(args)));
  }

  free(): void {
    this.#handle.free();
  }
}

export const random = (length: number) => crypto.getRandomValues(new Uint8Array(length));

/** The names of the fields differ between the languages: `updateTime` and `update_time`. */
export function toCore(o: object): Record<string, unknown> {
  const name = (k: string) => k.replace(/[A-Z]/g, (c) => `_${c.toLowerCase()}`);
  return Object.fromEntries(Object.entries(o).map(([k, v]) => [name(k), v]));
}

export function fromCore<T>(o: object): T {
  const name = (k: string) => k.replace(/_([a-z])/g, (_, c: string) => c.toUpperCase());
  return Object.fromEntries(Object.entries(o).map(([k, v]) => [name(k), v])) as T;
}
