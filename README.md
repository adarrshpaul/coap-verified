# coap-verified

Strict CoAP ([RFC 7252](https://www.rfc-editor.org/rfc/rfc7252)) for devices, servers and
serverless functions. One Rust core, with packages for TypeScript and Python.

[![CI](https://github.com/adarrshpaul/coap-verified/actions/workflows/ci.yml/badge.svg)](https://github.com/adarrshpaul/coap-verified/actions/workflows/ci.yml)

Write a CoAP handler one time. Run it on UDP, AWS Lambda, Google Cloud Run, Azure Functions or
Cloudflare Workers.

```ts
import { CoapApp } from 'coap-verified';

const app = new CoapApp({ token: process.env.COAP_TOKEN })
  .get('/sensors/:id', (req) => ({ id: req.params.id, celsius: 22.3 }));

export const handler = app.lambda;
```

```python
from coap_verified import App

app = App(token=os.environ["COAP_TOKEN"])

@app.get("/sensors/{id}")
def read(req):
    return {"id": req.params["id"], "celsius": 22.3}

handler = app.lambda_handler
```

> **Status: 0.2, not published to crates.io, npm or PyPI yet.** Build from source (below).
> "Verified" means tested as listed under [Tests](#tests). It is not a formal proof or a certificate.

## How it works on serverless platforms

Lambda, Cloud Run, Azure Functions and Workers do not accept UDP from devices. A small gateway does
the UDP work and calls your function over HTTPS:

```text
device ──CoAP/UDP──▶ coap-gateway ──HTTPS POST──▶ your function
                     deduplication                one CoAP message in,
                     acknowledgements             one CoAP message out
                     retransmission               no state
                     block-wise transfer
```

The gateway keeps its state in memory. Packets of one device must reach the same gateway instance,
so use a UDP load balancer with source-address affinity if you run more than one.

| Platform | TypeScript | Python | Checked with |
|---|---|---|---|
| UDP server | `serveUdp(app)` | `app.run_udp()` | aiocoap client |
| Google Cloud Run, containers | `createServer(app.node)` | `uvicorn main:app` | aiocoap through the gateway |
| Cloudflare Workers | `{ fetch: app.fetch }` | not available | aiocoap, local `workerd` runtime |
| Workers, CoAP over WebSockets ([RFC 8323](https://www.rfc-editor.org/rfc/rfc8323)) | `{ fetch: app.fetch }` | not available | aiocoap, local `workerd` runtime |
| AWS Lambda | `app.lambda` | `app.lambda_handler` | unit tests with sample events |
| Azure Functions | `app.azure` | `app.azure_function` | unit tests (TypeScript only) |
| Google Cloud Run functions | `app.node` | `app.cloud_function` | unit tests with sample requests |

Nothing in this table has run in a real cloud account yet. Complete examples:
[TypeScript](examples/typescript), [Python](examples/python).

### Run the gateway

```bash
COAP_TARGET=https://your-function.example COAP_TOKEN=your-secret cargo run --release -p coap-gateway
```

`coap-gateway --help` lists all settings. There is a [Dockerfile](gateway/Dockerfile).

## Rust

```rust
use coap_verified::server::{accept, Incoming, Policy, Response};

fn answer(datagram: &[u8]) -> Option<Vec<u8>> {
    let policy = Policy::default();
    match accept(datagram, &policy) {
        Incoming::Request(request) => {
            let response = Response::content(0, b"22.3 C");
            Some(request.context.reply(&response, &policy, 1))
        }
        Incoming::Reply(bytes) => Some(bytes),
        _ => None,
    }
}
```

The core has no dependencies, no `unsafe`, no sockets and no clock.

| Layer | Needs | Contents |
|---|---|---|
| `CoapPacket`, `CoapEncoder`, `stream`, `BlockValue` | `core` only | zero-copy codec for UDP, TCP and WebSockets |
| `server` | `alloc` | stateless rules: critical options, Reset, Accept, Block2 |
| `endpoint` | `alloc` | UDP server state: deduplication, separate responses, retransmission, Block1 and Block2, memory limits |

[`examples/udp_server.rs`](examples/udp_server.rs) is a full server that uses only the standard library.

## Security

- **No DTLS and no OSCORE.** CoAP over UDP is plain text and the sender address can be false. Use a
  private network or a VPN between the devices and the gateway.
- Give the gateway and the function the same `COAP_TOKEN`. Without it, anyone can call the function.
- A response block has at most 1024 bytes, but a false sender address can still direct responses at a
  victim. The Echo option (RFC 9175) that prevents this is not implemented. Do not open the gateway to
  the internet without a rate limit.

## Not implemented

Observe (RFC 7641), a client API, DTLS, OSCORE, EDHOC, Echo, multicast, proxying, Q-Block and CoAP over TCP
connections (only the framing). A request for Observe gets one normal response, which the RFC permits.

If you need these today, look at [aiocoap](https://github.com/chrysn/aiocoap),
[libcoap](https://libcoap.net) and [coap-rs](https://github.com/Covertness/coap-rs).

## Tests

| What | Where |
|---|---|
| RFC examples, and messages that version 0.1 handled wrongly | [`rfc7252_unit_tests`](tests/rfc7252_unit_tests.rs), [`parser_regressions`](tests/parser_regressions.rs) |
| Random and damaged messages, compared field by field with the `coap-lite` parser | [`codec_properties`](tests/codec_properties.rs) |
| Server side of 28 scenarios from the ETSI CoAP#4 list, our own reading | [`etsi_scenarios`](tests/etsi_scenarios.rs) |
| Simulated networks with 25% loss, duplicates and reordering: a request never runs two times | [`network_scenarios`](tests/network_scenarios.rs) |
| Floods, limits, bad uploads, expiry | [`network_scenarios`](tests/network_scenarios.rs), [`server_rules`](tests/server_rules.rs) |
| The independent aiocoap client against seven server setups | [`tests/interop`](tests/interop) |
| Wireshark's dissector reads our messages (CI) | [`check_tshark.sh`](scripts/check_tshark.sh) |

```bash
cargo test
```

Packages (needs Node 20 or later, `wasm-pack` and `maturin`):

```bash
cd bindings/typescript && npm ci && npm run build && npm test
```

```bash
pip install ./bindings/python pytest && pytest bindings/python/tests
```

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
