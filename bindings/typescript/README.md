# coap-verified for TypeScript

One CoAP app for UDP, AWS Lambda, Cloud Run, Azure Functions and Cloudflare Workers. The protocol
rules run in Rust, compiled to WebAssembly.

```ts
import { CoapApp } from 'coap-verified';

const app = new CoapApp({ token: (env) => env.COAP_TOKEN })
  .get('/sensors/:id', (req) => ({ id: req.params.id, celsius: 22.3 }));

export default { fetch: app.fetch };   // Cloudflare Workers
// export const handler = app.lambda;  // AWS Lambda (use token: process.env.COAP_TOKEN)
// createServer(app.node).listen(8080) // Cloud Run
// await serveUdp(app)                 // UDP, from 'coap-verified/udp'
// export default { connect: serveUdpFlow(app, { insecure: true }) }  // Workers with UDP (beta), 'coap-verified/workers-udp'
```

`SecureApp` adds OSCORE and commands that run at most one time. `coap-verified/workers-devices` keeps one Durable Object for
each device and can push over WebSockets. `coap-verified/telemetry` sends measurements in batches.

Lambda, Cloud Run and Azure Functions do not accept UDP. Put `coap-gateway` in front of them. Workers accept UDP in a
beta, without encryption and with a state that ends with the flow. See the
[repository README](https://github.com/adarrshpaul/coap-verified) for the full picture and the limits.
