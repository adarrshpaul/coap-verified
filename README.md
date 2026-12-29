# coap-verified

[![CI](https://github.com/adarrshpaul/coap-verified/actions/workflows/ci.yml/badge.svg)](https://github.com/adarrshpaul/coap-verified/actions/workflows/ci.yml)
[![Nightly search](https://github.com/adarrshpaul/coap-verified/actions/workflows/nightly.yml/badge.svg)](https://github.com/adarrshpaul/coap-verified/actions/workflows/nightly.yml)
[![Mutation testing](https://github.com/adarrshpaul/coap-verified/actions/workflows/mutation.yml/badge.svg)](https://github.com/adarrshpaul/coap-verified/actions/workflows/mutation.yml)

CoAP is the small UDP cousin of HTTP that sensors, locks and meters speak. This is a Rust implementation with packages
for TypeScript and Python. A TypeScript handler runs unchanged on a server, AWS Lambda, Google Cloud Run, Azure Functions
and Cloudflare Workers. For microcontrollers, there is a Rust server that needs no heap.

[![The website: the bytes of a recorded message on the left, and what the checker says about it on the right](docs/images/demo.png)](https://coap-verified.pages.dev)

The [website](https://coap-verified.pages.dev) ([source](demo)) replays one attack step by step, decodes any packet that you
paste, and links each claim to its test, proof or commit. The same attack in your terminal:

```bash
cargo run -p coap-demo --example replay -- 7
```

## Try it

You need [Rust](https://rustup.rs) 1.88 or later. Start a server:

```bash
cargo run --example udp_server
```

Then ask it for something from another terminal:

```bash
cargo run --example client -- 127.0.0.1:5683 get temperature
```

It answers `2.05 Content` and `22.3 C`. For the full setup with DTLS, a gateway and a function on your own computer, run
`deploy/local/try.sh`.

Do you use an AI assistant? Give it this sentence:

> Read https://github.com/adarrshpaul/coap-verified/blob/main/AGENTS.md and help me to try this library, then to deploy it.

## A handler

```ts
import { CoapApp } from 'coap-verified';

const app = new CoapApp({ token: process.env.COAP_TOKEN })
  .get('/sensors/:id', (req) => ({ id: req.params.id, celsius: 22.3 }));

export const handler = app.lambda;
```

```python
import os
from coap_verified import App

app = App(token=os.environ["COAP_TOKEN"])

@app.get("/sensors/{id}")
def read(req):
    return {"id": req.params["id"], "celsius": 22.3}

handler = app.lambda_handler
```

## What "verified" means here, and what it doesn't

Programs that we didn't write check this code. libcoap reads the same random bytes as our parser, the Kani model checker
proves 7 properties, Eclipse Californium runs its 46 ETSI tests, and clients such as aiocoap, lakers and Mbed TLS talk to
our servers. Everything runs on GitHub, where you can read the logs.

It is **not** formally verified as a whole. The proofs cover parsing of short messages, number encoding and the OSCORE
replay window; [the evidence page](docs/EVIDENCE.md#what-the-proofs-cover) says exactly which inputs. No independent
expert has reviewed the code, and we know of nobody who uses it in production. Only AWS and Cloudflare Workers have seen a
[real run](docs/CLOUD.md#results), both short, and Workers without direct UDP. Azure and Google Cloud have not.
Install it with `npm install coap-verified` or `pip install coap-verified`. The Rust crate isn't on crates.io yet: use this
repository as a git dependency.

**We found and repaired many faults in our own code this way.** [The list](docs/EVIDENCE.md#what-the-judges-found)
says what was wrong and what found it. Some were serious: a recorded "unlock" worked again after a power loss, and a flood
of messages could make a command run twice.

### Kinds of faults we test for

Published faults in CoAP software told us where to look. If you maintain a CoAP library, the packets in
[`vectors`](vectors) may save you time; they're plain CSV.

| Fault | What stops it here | Where to check |
|---|---|---|
| An option number overflows and becomes a different option | Checked sums, proven for all inputs of the parser step | [`proofs.rs`](src/proofs.rs) |
| One damaged packet ends the requests of other devices | A parse error touches no state | [`attacks.rs`](tests/attacks.rs) |
| Blocks of two uploads mix into a new command | Uploads are kept apart by Request-Tag | [`attacks.rs`](tests/attacks.rs) |
| A small request with a false address sends a large answer to a victim | Small answers until the client proves its address (Echo) | [`attacks.rs`](tests/attacks.rs) |
| A restart makes the encryption use a number twice | Numbers are reserved in storage before use | [`simulation.rs`](tests/simulation.rs) |
| Two servers run the same command | A claim in the shared store before the handler runs | [`cluster.rs`](tests/cluster.rs) |

[Eight published faults](docs/KNOWN-FAULTS.md) has the sources, the versions that repair them, and which ones worked
against us. The packets are in [`cve_class_regressions`](tests/cve_class_regressions): run
`cargo test --release --features oscore --test cve_class_regressions`. We also compare how
[five CoAP libraries](docs/LIBRARIES.md) read the same packets. [The security page](docs/SECURITY.md) has the full list, including the attacks that **still work**.

## Next to other CoAP libraries

| | coap-verified | libcoap | aiocoap | Californium | go-coap |
|---|---|---|---|---|---|
| Language | Rust, TypeScript, Python | C | Python | Java | Go |
| Public since | **October 2026** | 2015 | 2014 | 2015 | 2018 |
| OSCORE | Yes | Yes | Part | Yes | Yes |
| Group OSCORE | Part | Yes | Part | – | – |
| EDHOC | Part | – | Part | – | – |
| DTLS | 1.2 and 1.3 | Yes | Part | 1.2 | 1.2 and 1.3 |
| TCP | Yes, in Rust | Yes | Yes | Part | Yes |
| Resource Directory | Yes | Part | Yes | – | – |
| Access tokens (ACE) | Part | – | – | – | – |
| DNS over CoAP | Part | – | – | – | – |
| Handlers for cloud functions | Yes | – | – | – | – |
| Model-checking proofs | Part: 7, for short inputs | – | – | – | – |

"–" means that we found nothing in the project's documentation or source. [The full table](docs/COMPARISON.md) has 31 rows, coap-rs
and Zephyr, the sources, and advice on which one to use. If you need something with years of production use, it isn't ours.

## How it fits together

```mermaid
flowchart LR
  D[Device] -- "CoAP over DTLS, UDP" --> G[coap-gateway]
  G -- "HTTPS, one CoAP message" --> F["Your function<br/>Lambda, Cloud Run, Azure, Workers"]
  D -- "CoAP with OSCORE, UDP" --> W["Cloudflare Worker<br/>(beta)"]
  W --> O["Durable Object<br/>one for each device"]
```

Lambda, Cloud Run and Azure Functions don't accept UDP. The gateway does that part: encryption, duplicates,
acknowledgements, retransmission and large bodies. Your function gets one CoAP message in an HTTPS POST and returns one.
Workers can receive UDP themselves, and that's what we recommend if you want no servers at all.
[Which cloud to choose](docs/CLOUD.md) explains why, and lists what we haven't built.

[`deploy`](deploy) has an OpenTofu module each for AWS, Google Cloud and Azure, and a Worker for Cloudflare. If you try one
in a real account, [please send the result](docs/CLOUD.md), good or bad.

| Platform | TypeScript | Python | Checked with |
|---|---|---|---|
| UDP server | `serveUdp(app)` | `app.run_udp()` | aiocoap client |
| UDP server with DTLS | `serveDtls(app, { devices })` | `app.serve_dtls(devices=…)` | libcoap, OpenSSL |
| Google Cloud Run, containers | `createServer(app.node)` | `uvicorn main:app` | aiocoap through the gateway |
| Cloudflare Workers | `{ fetch: app.fetch }` | not available | aiocoap, local `workerd` runtime |
| Cloudflare Workers, UDP (beta) | `{ connect: serveUdpFlow(app, { insecure: true }) }` | not available | aiocoap, local `workerd` runtime |
| Workers, CoAP over WebSockets ([RFC 8323](https://www.rfc-editor.org/rfc/rfc8323)) | `{ fetch: app.fetch }` | not available | aiocoap, local `workerd` runtime |
| AWS Lambda | `app.lambda` | `app.lambda_handler` | unit tests with sample events |
| Azure Functions | `app.azure` | `app.azure_function` | unit tests |
| Google Cloud Run functions | `app.node` | `app.cloud_function` | unit tests with sample requests |

The table says how CI checks each one. In a real cloud account, only Lambda and Workers have run, Workers behind
the gateway and over WebSockets: [results](docs/CLOUD.md#results). Complete examples:
[TypeScript](examples/typescript), [Python](examples/python).

### UDP on Cloudflare Workers, without the gateway

Since 2026-12-16, Workers [receive UDP](https://developers.cloudflare.com/workers/runtime-apis/handlers/connect/) through
Spectrum, in public beta. That needs a domain on a Pro plan or higher, and the paid Spectrum add-on. An address on `workers.dev` cannot receive UDP. [`worker-udp.mjs`](examples/typescript/worker-udp.mjs) is a complete example.
Know these limits before you use it:

- **No DTLS.** `serveUdpFlow` starts only with `insecure: true`, or with an app that uses OSCORE:
  [`worker-devices.mjs`](examples/typescript/worker-devices.mjs) does that, and keeps the state of each device in a Durable
  Object. So a command does not run again when the address changes. The next point is about plain apps.
- **The state ends with the flow.** Cloudflare ends a flow when the client is quiet or gets a new address. A command
  that is repeated after that runs again, and an upload starts again with 4.08. Clients cannot observe for long.
- **Messages must stay below 1,200 bytes.** Spectrum drops fragments. Our blocks fit. Do not send very long options.

We tested this with a short idle timeout, a changed port, empty datagrams and a burst larger than the queue, all in the
local runtime.

### Push changes to clients

On the UDP servers, clients can observe a resource (RFC 7641). Mark the route, then call `notify`:

```ts
app.get('/door', () => state, { obs: true });
const server = await serveUdp(app);
await server.notify('/door');
```

In Python: `@app.get("/door", obs=True)`, `server = await app.serve_udp()` and `await server.notify("/door")`. If one observer has an error, the others still
get the change, and then `notify` raises it.

A device that sleeps behind a router can keep a WebSocket to a Worker open. The Worker pushes a change
when you call `notify`, encrypted with OSCORE: [`worker-devices.mjs`](examples/typescript/worker-devices.mjs).

### The gateway

- DTLS 1.2 with a different key for each device, or with X.509 certificates. With Connection IDs (RFC 9146), a session
  survives when the address of the device changes.
- Your function gets the verified device name as `request.identity`.
- Routes: send `/telemetry` to one cloud and `/alerts` to another.
- Several gateways work as one, and a removed device loses its session in about 2 seconds. A gateway that stops for an
  update gives its sessions to another one, if the devices use Connection IDs.
- `/healthz`, `/readyz` and Prometheus `/metrics`. Limits for each address. SIGTERM finishes running requests.

`coap-gateway --help` lists all settings. There is a [Dockerfile](gateway/Dockerfile).

**Can hundreds of devices send at the same moment, for example after a power cut?** Then run
`sysctl -w net.core.rmem_max=4194304` on the Linux computer of the gateway, or of your own UDP server. With the usual
value, Linux has space for about 440 small datagrams. It drops the others, and the devices must send them again.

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

The core has no dependencies (except with the features for encryption), no `unsafe`, no sockets and no clock.

| Layer | Needs | Contents |
|---|---|---|
| `CoapPacket`, `CoapEncoder`, `stream`, `BlockValue` | `core` only | zero-copy codec for UDP, TCP and WebSockets |
| `link` | `core` only | lists of resources: read, write and filter them (RFC 6690) |
| `http` | `core` only | status codes, methods and media types for a proxy between HTTP and CoAP (RFC 8075) |
| `server` | `alloc` | stateless rules: critical options, Reset, Accept, Block2 |
| `endpoint` | `alloc` | UDP server state: deduplication, separate responses, retransmission, Block1 and Block2, Observe, address check with Echo, memory limits |
| `client` | `alloc` | client state: retransmission, Block1 and Block2, Observe, Echo |
| `fixed` | `core` only | a full UDP server without a heap, for microcontrollers |
| `qblock` | `alloc` | faster block-wise transfer on bad networks (RFC 9177) |
| `proxy` | `alloc` | a forwarding proxy with a cache (RFC 7252), shared observations and loop protection (RFC 8768) |
| `rd` | `alloc` | a directory where devices register what they have (RFC 9176) |
| `senml`, `cbor`, `multipart`, `problem` | `alloc` | data formats for readings and errors (RFC 8428, 8790, 8949, 8710, 9290) |
| `dns` | `alloc` | DNS over CoAP (RFC 9953) |
| `oscore` | feature `oscore` | end-to-end encryption (RFC 8613), with the RustCrypto crates |
| `renew` | feature `oscore` | OSCORE for devices that cannot save a counter: new keys after each restart (RFC 8613 Appendix B.2) |
| `ace` | feature `oscore` | access tokens: who may do what, until when, and how to take it back (RFC 9200, 9203, 9237, 9770) |
| `stateless` | feature `oscore` | open requests that need no memory (RFC 8974) |
| `edhoc` | feature `edhoc` | key exchange for OSCORE (RFC 9528, RFC 9668) |
| `group` | feature `group` | multicast with Group OSCORE (RFC 10020, RFC 10021) |
| `connection` | `alloc` | CoAP over TCP, also inside TLS (RFC 8323). [Example with TLS](examples/tls) |
| `dtls` | feature `dtls`, Rust 1.89 | DTLS 1.2 and 1.3 with certificates, 1.2 with shared keys, Connection IDs. Client and server for many devices |

[`examples/udp_server.rs`](examples/udp_server.rs) is a full server that uses only the standard library.
[`examples/client.rs`](examples/client.rs) is a command-line client, and [`examples/dtls.rs`](examples/dtls.rs) has both with DTLS.
[`examples/secure_server.rs`](examples/secure_server.rs) adds OSCORE and Observe. There is also a complete
[proxy](examples/proxy.rs), [directory](examples/directory.rs), [DNS forwarder](examples/dns.rs),
[door with access tokens](examples/ace.rs) and [device that forgets everything at a restart](examples/renew.rs).

In TypeScript and Python there is also a client, and a proxy, a directory, access tokens, DNS over CoAP and the data formats:
see the guide of the [TypeScript](bindings/typescript/README.md#client) and the [Python](bindings/python/README.md#client)
package. TCP, Q-Block, EDHOC and groups are only in Rust.

## Security

[**The security page**](docs/SECURITY.md) lists ten areas: which attacks fail, which ones worked until we fixed them,
the test for each, and what is still open. In short:

- **Use `COAPS_LISTEN` (DTLS) for each network that you do not control.** `COAP_LISTEN` is plain text and
  the sender address can be false.
- The DTLS code is OpenSSL in the gateway, and [our changed copy](dtls/PATCHES.md) of the `dimpl` crate in the library. The part that connects it to many devices is ours. Nobody outside this
  project has reviewed it.
- The gateway decrypts DTLS, so it is a trusted part of the system. OSCORE encrypts from end to end. All
  three languages have it, for clients and servers. In Rust, save the result of `oscore::Context::reserve` before you send: a sequence number that is used twice breaks the encryption.
- `request.identity` is empty if the app has no token, because anyone could then send a false name.
- Give the gateway and the function the same `COAP_TOKEN`. Without it, anyone can call the function.
- With DTLS 1.2, a false sender address gets answers that are smaller than its requests, and with DTLS 1.3 at most three
  times as many bytes as it sent (RFC 9147). Without DTLS it gets at most about 136 bytes, until the client proves its
  address with an Echo option (RFC 9175). Clients without this option, such as aiocoap, still work, but with small blocks
  and without Observe. To change that, see `verify_addresses` (`COAP_VERIFY_ADDRESSES` in the gateway).
- `serveUdp` and `serve_udp` need `insecure` to listen on the network, or an app that encrypts: `SecureApp`, `RenewApp` or
  `TokenApp`. `serveProxy` and `serve_proxy` always need it.
- Use `authorize` to decide which device may use which resource:

```ts
new CoapApp({ token, authorize: (r) => r.method === 'GET' || r.identity === 'admin' });
```

```python
App(token=token, authorize=lambda r: r.method == "GET" or r.identity == "admin")
```

## Which RFCs work

[RFC coverage](docs/RFC-COVERAGE.md) lists each CoAP RFC with its status. The largest gaps are raw public keys,
key distribution for groups, and certificates over CoAP (EST). Most new parts exist in Rust only. If you need these today, look at
[aiocoap](https://github.com/chrysn/aiocoap), [libcoap](https://libcoap.net) and
[coap-rs](https://github.com/Covertness/coap-rs).

## More to read

- [Evidence](docs/EVIDENCE.md): who checks the code, what they found, what's still open
- [Side by side](docs/COMPARISON.md) with other CoAP libraries
- [Security](docs/SECURITY.md): attacks, results, and how to report a fault
- [Tests](docs/TESTS.md): every test suite, when it runs and how to run it
- [Checklist](docs/CHECKLIST.md) of 22 properties, and [the rules of RFC 7252](docs/RFC7252-RULES.md) one by one
- [Contributing](CONTRIBUTING.md) and [changes](CHANGELOG.md)

## Who makes this

[Adarrsh Paul](https://github.com/adarrshpaul) started coap-verified and directs it: the goals, which RFCs and clouds to
support, and the standard of proof. Several rounds of testing exist because Adarrsh rejected the results as too weak, and
those rounds found most of the faults on the evidence page.

Claude, an AI model by Anthropic, wrote much of the code and tests under that direction. We say so because you should
know it before you trust the code, and because it's the reason for so many outside checks.

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
