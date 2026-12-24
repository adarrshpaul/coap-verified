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
> "Verified" means that judges outside this project check it: libcoap reads the same bytes as our parser, the
> Kani model checker proves 7 properties, and independent clients use it over a bad network.
> [**Evidence**](docs/EVIDENCE.md) has the results, the faults that they found, and what is still open. It is not a
> certificate, and no independent person has reviewed the code yet.

## Tests that try to break it

[![Mutation testing](https://github.com/adarrshpaul/coap-verified/actions/workflows/mutation.yml/badge.svg)](https://github.com/adarrshpaul/coap-verified/actions/workflows/mutation.yml)

All of these run on GitHub, so you can read the logs and do not have to trust us:

- **Fuzzing:** libcoap and our parser read the same random bytes. Nine targets, each with and without debug checks. One of
  them gets behind the encryption, where random bytes never come.
- **Proofs:** Kani checks 7 properties for all inputs of a limited size.
- **A second, simple server:** random conversations must give the same result on both.
- **Bad networks:** loss, restarts, new addresses, and 120 simulated days with crashes and damaged memory.
- **Other programs:** aiocoap, libcoap, lakers, Mbed TLS, Wireshark and the 46 ETSI tests of Eclipse Californium.
- **Other processors:** emulated big-endian and 32-bit.
- **Mutation testing:** each week we break the code on purpose and look if a test notices.

| When | What runs | Where |
|---|---|---|
| Before a commit, about a minute | format, lint, all Rust tests with fewer random cases | your computer: `scripts/check.sh` |
| Each pull request | everything above, with a short fuzz run | [GitHub](.github/workflows/ci.yml) |
| Each night | 9 fuzz targets for 25 minutes in each of 2 modes, 1.2 million random conversations, as many networks and 120,000 simulated clusters | [GitHub](.github/workflows/nightly.yml) |
| Each Sunday | mutation testing of all lines | [GitHub](.github/workflows/mutation.yml) |

`scripts/check.sh clean` deletes the build output.

**We found and repaired many faults in our own code this way.** [All 33 entries](docs/EVIDENCE.md#what-the-judges-found)
say what was wrong and what found it, including the serious ones: a replayed "unlock" that worked after a power loss, and
a flood that made a command run two times. [What is still open](docs/EVIDENCE.md#still-open) is there too.

## How it works on serverless platforms

Lambda, Cloud Run and Azure Functions do not accept UDP from devices. A small gateway does
the UDP work and calls your function over HTTPS. It also works for Workers:

```text
device ──CoAPs/UDP─▶ coap-gateway ──HTTPS POST──▶ your function
                     deduplication                one CoAP message in,
                     acknowledgements             one CoAP message out
                     retransmission               no state
                     block-wise transfer
                     DTLS, device identity
```

The gateway keeps its state in memory. If you run more than one, they send packets to each other, so a device with
Connection IDs keeps its session when its address changes. Other devices need a load balancer with source-address affinity.

**[Which cloud to choose](docs/CLOUD.md):** for UDP without servers we recommend Cloudflare Workers with one Durable Object
for each device. For AWS, Azure and Google Cloud, use the gateway. The page also lists what we did not build.

| Platform | TypeScript | Python | Checked with |
|---|---|---|---|
| UDP server | `serveUdp(app)` | `app.run_udp()` | aiocoap client |
| Google Cloud Run, containers | `createServer(app.node)` | `uvicorn main:app` | aiocoap through the gateway |
| Cloudflare Workers | `{ fetch: app.fetch }` | not available | aiocoap, local `workerd` runtime |
| Cloudflare Workers, UDP (beta) | `{ connect: serveUdpFlow(app, { insecure: true }) }` | not available | aiocoap, local `workerd` runtime |
| Workers, CoAP over WebSockets ([RFC 8323](https://www.rfc-editor.org/rfc/rfc8323)) | `{ fetch: app.fetch }` | not available | aiocoap, local `workerd` runtime |
| AWS Lambda | `app.lambda` | `app.lambda_handler` | unit tests with sample events |
| Azure Functions | `app.azure` | `app.azure_function` | unit tests (TypeScript only) |
| Google Cloud Run functions | `app.node` | `app.cloud_function` | unit tests with sample requests |

Nothing in this table has run in a real cloud account yet. Complete examples:
[TypeScript](examples/typescript), [Python](examples/python).

### UDP on Cloudflare Workers, without the gateway

Since 2026-12-16, Workers [receive UDP](https://developers.cloudflare.com/workers/runtime-apis/handlers/connect/) through
Spectrum, in public beta. Spectrum needs a paid plan. [`worker-udp.mjs`](examples/typescript/worker-udp.mjs) is a complete example.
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

- DTLS 1.2 with a different key for each device, or with X.509 certificates. With Connection IDs (RFC 9146), a session
  survives when the address of the device changes.
- Your function gets the verified device name as `request.identity`.
- Routes: send `/telemetry` to one cloud and `/alerts` to another.
- Several gateways work as one, and a removed device loses its session in about 2 seconds.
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

The core has no dependencies (except with the features for encryption), no `unsafe`, no sockets and no clock.

| Layer | Needs | Contents |
|---|---|---|
| `CoapPacket`, `CoapEncoder`, `stream`, `BlockValue` | `core` only | zero-copy codec for UDP, TCP and WebSockets |
| `server` | `alloc` | stateless rules: critical options, Reset, Accept, Block2 |
| `endpoint` | `alloc` | UDP server state: deduplication, separate responses, retransmission, Block1 and Block2, Observe, address check with Echo, memory limits |
| `client` | `alloc` | client state: retransmission, Block1 and Block2, Observe, Echo |
| `fixed` | `core` only | a full UDP server without a heap, for microcontrollers |
| `qblock` | `alloc` | faster block-wise transfer on bad networks (RFC 9177) |
| `proxy` | `alloc` | loop protection for proxies (RFC 8768) |
| `oscore` | feature `oscore` | end-to-end encryption (RFC 8613), with the RustCrypto crates |
| `edhoc` | feature `edhoc` | key exchange for OSCORE (RFC 9528, RFC 9668) |
| `group` | feature `group` | multicast with Group OSCORE (RFC 10020, RFC 10021) |

[`examples/udp_server.rs`](examples/udp_server.rs) is a full server that uses only the standard library.
[`examples/client.rs`](examples/client.rs) is a command-line client.
[`examples/secure_server.rs`](examples/secure_server.rs) adds OSCORE and Observe.

## Security

[**The security page**](docs/SECURITY.md) lists ten areas: which attacks fail, which ones worked until we fixed them,
the test for each, and what is still open. In short:

- **Use `COAPS_LISTEN` (DTLS) for each network that you do not control.** `COAP_LISTEN` is plain text and
  the sender address can be false.
- The DTLS code is OpenSSL. The part that connects it to many devices is ours. Nobody outside this
  project has reviewed it.
- The gateway decrypts DTLS, so it is a trusted part of the system. OSCORE encrypts from end to end. The Rust
  library has it, and TypeScript has it for servers (`SecureApp`). In Rust, save the result of `oscore::Context::reserve` before you send: a sequence number that is used twice breaks the encryption.
- `request.identity` is empty if the app has no token, because anyone could then send a false name.
- Give the gateway and the function the same `COAP_TOKEN`. Without it, anyone can call the function.
- With DTLS, a false sender address gets one answer that is smaller than its request. Without DTLS it gets at most
  about 136 bytes, until the client proves its address with an Echo option (RFC 9175). Clients without this option, such
  as aiocoap, still work, but with small blocks and without Observe. To change that, see `verify_addresses`
  (`COAP_VERIFY_ADDRESSES` in the gateway).
- `serveUdp` and `serve_udp` have no encryption. They need `insecure` to listen on the network.
- Use `authorize` to decide which device may use which resource:

```ts
new CoapApp({ token, authorize: (r) => r.method === 'GET' || r.identity === 'admin' });
```

```python
App(token=token, authorize=lambda r: r.method == "GET" or r.identity == "admin")
```

## Which RFCs work

[**RFC coverage**](docs/RFC-COVERAGE.md) lists each CoAP RFC with its status. The largest gaps are proxying,
CoAP over TCP connections, DTLS 1.3 and key distribution for groups. The client and end-to-end encryption are in Rust only.

If you need these today, look at [aiocoap](https://github.com/chrysn/aiocoap),
[libcoap](https://libcoap.net) and [coap-rs](https://github.com/Covertness/coap-rs).

## Tests

Start with [the evidence that does not depend on us](docs/EVIDENCE.md),
[the checklist with 22 properties](docs/CHECKLIST.md) and [the rules of RFC 7252](docs/RFC7252-RULES.md). The full list:

| What | Where |
|---|---|
| RFC examples, and messages that version 0.1 handled wrongly | [`rfc7252_unit_tests`](tests/rfc7252_unit_tests.rs), [`parser_regressions`](tests/parser_regressions.rs) |
| Random and damaged messages, compared field by field with the `coap-lite` parser | [`codec_properties`](tests/codec_properties.rs) |
| Server side of 28 scenarios from the ETSI CoAP#4 list, our own reading | [`etsi_scenarios`](tests/etsi_scenarios.rs) |
| Simulated networks with 25% loss, duplicates and reordering: a request never runs two times | [`network_scenarios`](tests/network_scenarios.rs) |
| 29 attacks with well-formed messages | [`attacks`](tests/attacks.rs) |
| Our parser and libcoap with the same random bytes; random sequences for the server and the client | [`fuzz`](fuzz) |
| Proofs for all inputs of a limited size | [`proofs.rs`](src/proofs.rs) |
| The heap during 8 attacks | [`memory_limits`](tests/memory_limits.rs) |
| aiocoap clients over a network that loses 15% of the packets | [`chaos.py`](tests/interop/chaos.py) |
| A simple server as the reference, random networks with small limits, simulated months with crashes | [`model`](tests/model.rs), [`scenarios`](tests/scenarios.rs), [`simulation`](tests/simulation.rs) |
| Both of our servers send the same bytes in random conversations | [`fixed`](tests/fixed.rs) |
| Clock jumps, largest block numbers, wrong UTF-8 | [`pockets`](tests/pockets.rs) |
| Floods, limits, bad uploads, expiry | [`network_scenarios`](tests/network_scenarios.rs), [`server_rules`](tests/server_rules.rs) |
| The independent aiocoap client against seven server setups | [`tests/interop`](tests/interop) |
| The independent libcoap client with DTLS: wrong keys, false certificates, removed devices, loss, floods, shutdown | [`secure.py`](tests/interop/secure.py) |
| DTLS attacks: false addresses, replay, damaged records, handshake floods | [`dtls.rs`](gateway/src/dtls.rs) |
| Cloud modules with mock APIs, and each function package as its platform calls it | [`deploy`](deploy) |
| Exact limits and rare paths that mutation testing showed were unguarded, and a recount of all memory counters after each random step | [`precise_rules`](tests/precise_rules.rs), [`endpoint_audit`](src/endpoint_audit.rs) |
| OSCORE test vectors of RFC 8613, replay, and every single-bit change of a message | [`oscore`](tests/oscore.rs) |
| OSCORE, Observe, Echo and our client with aiocoap and libcoap | [`oscore.py`](tests/interop/oscore.py) |
| Our option, code and Content-Format tables against the IANA registries | [`registry`](tests/registry.rs) |
| Each claim of the demo page | [`claims.rs`](demo/tests/claims.rs) |
| EDHOC with lakers and aiocoap, Q-Block with libcoap, groups with aiocoap | [`edhoc.py`](tests/interop/edhoc.py), [`qblock.py`](tests/interop/qblock.py), [`group.py`](tests/interop/group.py) |
| DTLS Connection IDs with Mbed TLS | [`cid.py`](tests/interop/cid.py) |
| The 46 ETSI tests of the Eclipse Californium checker | [`etsi.py`](tests/interop/etsi.py) |
| Wireshark's dissector reads our messages (CI) | [`check_tshark.sh`](scripts/check_tshark.sh) |

```bash
cargo test --features group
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
