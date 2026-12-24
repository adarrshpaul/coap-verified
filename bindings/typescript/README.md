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

Lambda, Cloud Run and Azure Functions do not accept UDP. Put `coap-gateway` in front of them. Workers accept UDP in a
beta, without encryption and with a state that ends with the flow. See the
[repository README](https://github.com/adarrshpaul/coap-verified) for the full picture and the limits.
