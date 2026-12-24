// One app for every platform. The other files in this folder only connect it.
import { CoapApp } from 'coap-verified';

/** `token` protects the function URL. Give the same value to coap-gateway (COAP_TOKEN). */
export const createApp = (token) =>
  new CoapApp(token === undefined ? {} : { token })
    .get('/temperature', () => '22.3 C', { rt: 'temperature' })
    .get('/large', () => new Uint8Array(5000).fill(0xff))
    .get('/slow', async () => {
      await new Promise((resolve) => setTimeout(resolve, 3000));
      return 'done';
    })
    // The device name that the gateway verified with DTLS.
    .get('/me', (request) => request.identity ?? 'unknown')
    .post('/echo', (request) => request.payload);
