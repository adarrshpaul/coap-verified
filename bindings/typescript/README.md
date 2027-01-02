# coap-verified for TypeScript

One CoAP app for UDP, AWS Lambda, Cloud Run, Azure Functions and Cloudflare Workers. The protocol
rules run in Rust, compiled to WebAssembly.

```ts
import { CoapApp } from 'coap-verified';

const app = new CoapApp({ token: (env) => env.COAP_TOKEN })
  .get('/sensors/:id', (req) => ({ id: req.params.id, celsius: 22.3 }));

export default { fetch: app.fetch };   // Cloudflare Workers
// export const handler = app.lambda;  // AWS Lambda (use token: process.env.COAP_TOKEN)
// createServer(app.node).listen(8080) // Cloud Run (use token: process.env.COAP_TOKEN)
// await serveUdp(app)                 // UDP, from 'coap-verified/udp'
// export default { connect: serveUdpFlow(app, { insecure: true }) }  // Workers with UDP (beta), 'coap-verified/workers-udp'
```

`SecureApp` adds OSCORE and commands that run at most one time. `coap-verified/workers-devices` keeps one Durable Object for
each device and can push over WebSockets. `coap-verified/telemetry` sends measurements in batches.

## Client

```ts
import { connect } from 'coap-verified/client';

const lamp = await connect('coap://192.0.2.7');
console.log((await lamp.get('/light')).text());
for await (const { response, stale } of lamp.observe('/light')) console.log(stale ? 'no news' : response.text());
```

It repeats lost messages and joins large bodies. `keys` or `login` encrypt each request with OSCORE. Plain UDP (`coap://`)
and DTLS (`coaps://`) need Node. WebSockets (`coap+ws://` and `coaps+ws://`, with optional `{ tls: { ca, server? } }`) need
Node >= 22 (`globalThis.WebSocket`). Over WebSockets, a request fails with `RequestError('timeout')`
after 60 s without an answer (`timeout`, in milliseconds). While a request waits or an observation runs, the client sends a
CoAP Ping after a quarter of that time in silence, and gives up the connection if nothing arrives in another quarter. A
server that does not answer the upgrade fails with `RequestError('handshake')` after 10 s. During one large encrypted upload, send fewer than 32 other requests: else the
server refuses the upload as too old (RFC 8613 section 7.4).

## DTLS

```ts
import { serveDtls } from 'coap-verified/dtls';

// 16 random bytes for each device. `request.identity` is then 'lamp-7'.
const server = await serveDtls(app, { host: '0.0.0.0', devices: { 'lamp-7': key } });

const lamp = await connect('coaps://192.0.2.7', { dtls: { identity: 'lamp-7', key } });
```

With certificates (PEM, ECDSA only), the server has `certificate: { chain, key }`, and `clientCa` if devices must have one
too. The client has `dtls: { ca, certificate? }`. It uses DTLS 1.3, or 1.2 if the server has nothing newer. A device with a
Connection ID keeps its session after a new address. This needs Node, not Workers. Lists of withdrawn certificates are not
read, and nobody outside the project has reviewed this code.

## More modules

| Import | For |
|---|---|
| `coap-verified/renew` | `RenewApp`: encryption without a store. Both sides make new keys after a restart |
| `coap-verified/ace` | `TokenApp`: access tokens with rights and an end. Also makes tokens |
| `coap-verified/directory` | `ResourceDirectory`: devices register, clients find them. `Registration` keeps a device in one |
| `coap-verified/proxy` | `serveProxy`: a proxy with a cache |
| `coap-verified/dns` | DNS over CoAP |
| `coap-verified/senml`, `multipart`, `problem`, `cbor` | data formats |
| `coap-verified/stateless` | the state of a request in its token |

`RenewApp`, `TokenApp`, `ResourceDirectory` and the proxy keep their state in the memory of one process. Use them for a server,
and `SecureApp` for cloud functions.

## Cloud

[A function for each cloud, step by step](https://github.com/adarrshpaul/coap-verified#use-it-in-the-cloud).

Lambda, Cloud Run and Azure Functions do not accept UDP. Put `coap-gateway` in front of them. Workers accept UDP in a
beta, without DTLS and with a state that ends with the flow. `coap-verified/workers-devices` with OSCORE solves both. See the
[repository README](https://github.com/adarrshpaul/coap-verified) for the full picture and the limits.
