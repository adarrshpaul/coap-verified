// Your code. The same file runs on AWS, Google Cloud, Azure and Cloudflare.
import { CoapApp } from 'coap-verified';

export const createApp = (token) =>
  new CoapApp({ token })
    // `request.identity` is the device name that the gateway verified with DTLS.
    .get('/me', (request) => request.identity ?? 'unknown')
    .post('/telemetry', (request) => {
      if (!request.identity) throw new Error('no device identity');
      // The platform sends this line to its log service. Replace it with your queue or database.
      console.log(JSON.stringify({ device: request.identity, bytes: request.payload.length }));
    });
