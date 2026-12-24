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
device ──CoAPs/UDP─▶ coap-gateway ──HTTPS POST──▶ your function
                     deduplication                one CoAP message in,
                     acknowledgements             one CoAP message out
                     retransmission               no state
                     block-wise transfer
                     DTLS, device identity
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

### Push changes to clients

On the UDP servers, clients can observe a resource (RFC 7641). Mark the route, then call `notify`:

```ts
app.get('/door', () => state, { obs: true });
const server = await serveUdp(app);
await server.notify('/door');
```

In Python: `@app.get("/door", obs=True)`, `server = await app.serve_udp()` and `await server.notify("/door")`.

### Try it on your computer

[`demo`](demo) is a page in which you attack a door lock: lose, replay and change real CoAP packets.

This starts a function and an encrypted gateway, and prints a `coap-client` command to call it:

```bash
deploy/local/try.sh
```

### Deploy it

[`deploy`](deploy) has one OpenTofu module each for AWS, Google Cloud and Azure, and a Worker for
Cloudflare. You choose the cloud of the gateway and the cloud of each function separately.

### The gateway

- DTLS 1.2 with a different key for each device, or with X.509 certificates.
- Your function gets the verified device name as `request.identity`.
- Routes: send `/telemetry` to one cloud and `/alerts` to another.
- `/healthz`, `/readyz` and Prometheus `/metrics`. Limits for each address. SIGTERM finishes running requests.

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

The core has no dependencies (except with the `oscore` feature), no `unsafe`, no sockets and no clock.

| Layer | Needs | Contents |
|---|---|---|
| `CoapPacket`, `CoapEncoder`, `stream`, `BlockValue` | `core` only | zero-copy codec for UDP, TCP and WebSockets |
| `server` | `alloc` | stateless rules: critical options, Reset, Accept, Block2 |
| `endpoint` | `alloc` | UDP server state: deduplication, separate responses, retransmission, Block1 and Block2, Observe, Echo, memory limits |
| `client` | `alloc` | client state: retransmission, Block1 and Block2, Observe, Echo |
| `oscore` | feature `oscore` | end-to-end encryption (RFC 8613), with the RustCrypto crates |

[`examples/udp_server.rs`](examples/udp_server.rs) is a full server that uses only the standard library.
[`examples/client.rs`](examples/client.rs) is a command-line client.
[`examples/secure_server.rs`](examples/secure_server.rs) adds OSCORE and Observe.

## Security

- **Use `COAPS_LISTEN` (DTLS) for each network that you do not control.** `COAP_LISTEN` is plain text and
  the sender address can be false.
- The DTLS code is OpenSSL. The part that connects it to many devices is ours. Nobody outside this
  project has reviewed it.
- The gateway decrypts DTLS, so it is a trusted part of the system. OSCORE encrypts from end to end, but only the Rust
  library has it. Save `oscore::Context::state`: a sequence number that is used twice breaks the encryption.
- `request.identity` is empty if the app has no token, because anyone could then send a false name.
- Give the gateway and the function the same `COAP_TOKEN`. Without it, anyone can call the function.
- With DTLS, a false sender address gets one answer that is smaller than its request. Without DTLS it can
  direct responses of up to 1024 bytes at a victim, because the gateway
  does not use the Echo option (RFC 9175) yet. In Rust, set `Config::echo_secret`.

## Which RFCs work

[**RFC coverage**](docs/RFC-COVERAGE.md) lists each CoAP RFC with its status. The largest gaps are EDHOC, multicast,
proxying, CoAP over TCP connections, DTLS 1.3 and Connection IDs. OSCORE and the client are in Rust only.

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
| The independent libcoap client with DTLS: wrong keys, false certificates, removed devices, loss, floods, shutdown | [`secure.py`](tests/interop/secure.py) |
| DTLS attacks: false addresses, replay, damaged records, handshake floods | [`dtls.rs`](gateway/src/dtls.rs) |
| Cloud modules with mock APIs, and each function package as its platform calls it | [`deploy`](deploy) |
| OSCORE test vectors of RFC 8613, replay, and every single-bit change of a message | [`oscore`](tests/oscore.rs) |
| OSCORE, Observe, Echo and our client with aiocoap and libcoap | [`oscore.py`](tests/interop/oscore.py) |
| Our option, code and Content-Format tables against the IANA registries | [`registry`](tests/registry.rs) |
| Each claim of the demo page | [`claims.rs`](demo/tests/claims.rs) |
| Wireshark's dissector reads our messages (CI) | [`check_tshark.sh`](scripts/check_tshark.sh) |

```bash
cargo test --features oscore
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
