import type { CoapApp } from './app.js';
import { Engine } from './engine.js';

/** The part of the Workers `Socket` that we use. */
export interface UdpFlow {
  readonly protocol?: string;
  readonly readable: AsyncIterable<Uint8Array>;
  readonly writable: WritableStream<Uint8Array>;
}

export interface UdpFlowOptions {
  /** UDP on Workers has no encryption, and the port is open to the internet. You must accept that. */
  insecure: true;
  /** Largest joined upload in bytes. Default 64 KiB: all flows in an isolate share 128 MB. */
  maxBody?: number;
  /** See `UdpOptions.verifyAddresses`. Default `true`. */
  verifyAddresses?: boolean;
}

/** Cloudflare Spectrum drops fragments without a message. The Workers documentation gives this limit. */
const MAX_DATAGRAM = 1200;

/**
 * Makes a `connect` handler for Cloudflare Workers, which receive UDP through Spectrum (beta).
 *
 * The state lives as long as the flow: one client address and port, until the idle timeout. After that,
 * a repeated command runs again, and a half-finished upload starts again. Use coap-gateway if a command
 * must not run two times, or if clients observe resources.
 */
export function serveUdpFlow(app: CoapApp, options: UdpFlowOptions): (flow: UdpFlow) => Promise<void> {
  if (!options?.insecure) {
    throw new Error('UDP on Workers is open to the internet without encryption: set insecure, or use coap-gateway');
  }
  return async (flow) => {
    if (flow.protocol !== undefined && flow.protocol !== 'udp') throw new Error(`not UDP: ${flow.protocol}`);
    const writer = flow.writable.getWriter();
    const engine = new Engine(
      app,
      (_, bytes) => {
        if (bytes.length >= MAX_DATAGRAM) console.error(`CoAP message of ${bytes.length} bytes: Spectrum can drop it`);
        // The flow can end first. The client then asks again.
        writer.write(bytes).catch(() => {});
      },
      { maxBody: 64 * 1024, ...options },
    );
    try {
      for await (const bytes of flow.readable) engine.receive('', bytes);
    } finally {
      engine.close();
      writer.releaseLock();
    }
  };
}
