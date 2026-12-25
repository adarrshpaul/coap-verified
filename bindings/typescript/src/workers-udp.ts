import type { CoapApp } from './app.js';
import { Engine } from './engine.js';

/** The part of the Workers `Socket` that we use. */
export interface UdpFlow {
  readonly protocol?: string;
  readonly readable: AsyncIterable<Uint8Array>;
  readonly writable: WritableStream<Uint8Array>;
}

export interface UdpFlowOptions {
  /**
   * The port is open to the internet, and Workers have no DTLS. Use a `DeviceRouter` or a `SecureApp`,
   * which encrypt from end to end. For a plain app, you must accept that everybody can read and write.
   */
  insecure?: true;
  /**
   * The flow ends after this number of requests, and the next packet of the client starts a new one.
   * Cloudflare limits the calls to other services in one flow: 10,000 on the paid plan. The free plan
   * permits 50, and 1,000 to services of Cloudflare. Default 900. On the free plan set 40. Use a
   * smaller number if your handlers make more than one call.
   */
  maxRequests?: number;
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
 * The state here lives as long as the flow: one client address and port, until the idle timeout. After
 * that, a half-finished upload starts again. A repeated command runs again with a plain app. With a
 * `DeviceRouter` it does not, because the Durable Object of the device knows it. Observe is not
 * possible: a Worker cannot send to a client whose flow has ended.
 */
export function serveUdpFlow(app: CoapApp, options: UdpFlowOptions = {}): (flow: UdpFlow) => Promise<void> {
  if (!app.encrypted && !options.insecure) {
    throw new Error('UDP on Workers is open to the internet: use DeviceRouter or coap-gateway, or set insecure');
  }
  const { maxRequests = 900 } = options;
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
      for await (const bytes of flow.readable) {
        engine.receive('', bytes);
        if (engine.requests >= maxRequests) break;
      }
      await engine.idle();
    } finally {
      engine.close();
      writer.releaseLock();
    }
  };
}
