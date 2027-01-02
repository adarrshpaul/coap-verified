# coap-verified

[![crates.io](https://img.shields.io/crates/v/coap-verified?label=crates.io)](https://crates.io/crates/coap-verified)
[![npm](https://img.shields.io/npm/v/coap-verified?label=npm)](https://www.npmjs.com/package/coap-verified)
[![PyPI](https://img.shields.io/pypi/v/coap-verified?label=PyPI)](https://pypi.org/project/coap-verified/)
[![CI](https://github.com/adarrshpaul/coap-verified/actions/workflows/ci.yml/badge.svg)](https://github.com/adarrshpaul/coap-verified/actions/workflows/ci.yml)
[![Nightly search](https://github.com/adarrshpaul/coap-verified/actions/workflows/nightly.yml/badge.svg)](https://github.com/adarrshpaul/coap-verified/actions/workflows/nightly.yml)
[![Mutation testing](https://github.com/adarrshpaul/coap-verified/actions/workflows/mutation.yml/badge.svg)](https://github.com/adarrshpaul/coap-verified/actions/workflows/mutation.yml)

CoAP is the small UDP cousin of HTTP that sensors, locks and meters speak. This is a Rust implementation with packages
for TypeScript and Python. A TypeScript handler runs unchanged on a server, AWS Lambda, Google Cloud Run, Azure Functions
and Cloudflare Workers. For microcontrollers, there is a Rust server that needs no heap.

## Install

| You write | Install | Package |
|---|---|---|
| Rust | `cargo add coap-verified` | [crates.io](https://crates.io/crates/coap-verified), [documentation](https://docs.rs/coap-verified) |
| TypeScript or JavaScript | `npm install coap-verified` (Node 22+ for WebSockets) | [npm](https://www.npmjs.com/package/coap-verified) |
| Python | `pip install coap-verified` (`pip install 'coap-verified[ws]'` for WebSockets) | [PyPI](https://pypi.org/project/coap-verified/) |

Lambda, Cloud Run and Azure Functions don't accept UDP, so there is also a ready gateway image to put in front of them, for Intel
and Arm: `public.ecr.aws/z1r5e1u1/coap-gateway:0.3.0`. [How to use it all in the cloud](#use-it-in-the-cloud).

[![The website: the bytes of a recorded message on the left, and what the checker says about it on the right](docs/images/demo.png)](https://coap-verified.pages.dev)

The [website](https://coap-verified.pages.dev) ([source](demo)) replays one attack step by step, decodes any packet that you
paste, and links each claim to its test, proof or commit. The same attack in your terminal:

```bash
cargo run -p coap-demo --example replay -- 7
```

## Try it in one minute

A lamp and a client, both on your computer. You need no cloud, no Rust and no other CoAP program. Save two files, start the
first in one terminal and the second in another. The client prints `off`, then `on`.

**Node.js 20 or later:** `npm install coap-verified`, then `node server.mjs` and `node client.mjs`.

```js
// server.mjs
import { CoapApp } from 'coap-verified';
import { serveUdp } from 'coap-verified/udp';

let light = 'off';
const app = new CoapApp()
  .get('/light', () => light)
  .put('/light', (request) => {
    light = request.text();
  });
await serveUdp(app); // on this computer only, port 5683
console.log('The lamp listens. Stop it with Ctrl+C.');
```

```js
// client.mjs
import { connect } from 'coap-verified/client';

const lamp = await connect('coap://127.0.0.1');
console.log((await lamp.get('/light')).text());
await lamp.put('/light', 'on');
console.log((await lamp.get('/light')).text());
lamp.close();
```

**Python 3.9 or later:** `pip install coap-verified`, then `python server.py` and `python client.py`.

```python
# server.py
from coap_verified import App

app = App()
light = "off"


@app.get("/light")
def read(request):
    return light


@app.put("/light")
def write(request):
    global light
    light = request.text()


print("The lamp listens. Stop it with Ctrl+C.")
app.run_udp()  # on this computer only, port 5683
```

```python
# client.py
import asyncio

from coap_verified import connect


async def main():
    async with await connect("coap://127.0.0.1") as lamp:
        print((await lamp.get("/light")).text())
        await lamp.put("/light", "on")
        print((await lamp.get("/light")).text())


asyncio.run(main())
```

This is plain CoAP. For a network, use DTLS encryption: [TypeScript](bindings/typescript/README.md#dtls),
[Python](bindings/python/README.md#dtls).

**Rust 1.88 or later:** run the examples of this repository.

```bash
git clone https://github.com/adarrshpaul/coap-verified && cd coap-verified
```

```bash
cargo run --example udp_server
```

```bash
cargo run --example client -- 127.0.0.1:5683 get temperature
```

It answers `2.05 Content` and `22.3 C`. For DTLS, a gateway and a function on your own computer, run `sh deploy/local/try.sh`.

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

## Use it in the cloud

```text
device ── CoAP with DTLS, over UDP ──▶ coap-gateway ── HTTPS ──▶ your function
```

Lambda, Cloud Run and Azure Functions don't accept UDP. So you need two parts: a function with your code and one of our packages,
and the gateway, which is a ready image. For the function you don't need a copy of this repository.

### 1. Write the function

`app.mjs` and `main.py` are each one file for AWS, Google Cloud and Azure. The function works only if `COAP_TOKEN` is set. Make one
with `openssl rand -hex 24`, and give the same one to the gateway.

**TypeScript or JavaScript:** `npm install coap-verified`

```js
// app.mjs
import { CoapApp } from 'coap-verified';

const app = new CoapApp({ token: process.env.COAP_TOKEN })
  .get('/temperature', () => '22.3 C');

export const handler = app.lambda; // AWS Lambda
export const coap = app.node; // Google Cloud Run
export const azure = app.azure; // Azure Functions
```

Cloudflare Workers give the token to each request, so there the file is:

```js
// worker.mjs
import { CoapApp } from 'coap-verified';

const app = new CoapApp({ token: (env) => env.COAP_TOKEN })
  .get('/temperature', () => '22.3 C');

export default { fetch: app.fetch };
```

**Python:** `pip install coap-verified`

```python
# main.py
import os
from coap_verified import App

app = App(token=os.environ["COAP_TOKEN"])


@app.get("/temperature")
def temperature(request):
    return "22.3 C"


handler = app.lambda_handler  # AWS Lambda


def coap(request):  # Google Cloud Run. Its framework accepts only a plain function
    return app.cloud_function(request)
```

**Rust:** the crate has no ready handler for functions, so a small web server calls it. This program runs on Lambda and in any container.

<details>
<summary>The Rust program</summary>

```bash
cargo add coap-verified axum lambda_http subtle
```

```bash
cargo add tokio --features macros,net,rt-multi-thread
```

```rust,ignore
// src/main.rs
use axum::{body::Bytes, http::HeaderMap, http::StatusCode, routing::post, Router};
use coap_verified::server::{accept, Incoming, Policy, Request, Response};
use coap_verified::Code;
use subtle::ConstantTimeEq;

fn handle(request: &Request) -> Response {
    let path = request.path();
    let path: Vec<&str> = path.iter().map(String::as_str).collect();
    match (request.method, path.as_slice()) {
        (Code::GET, ["temperature"]) => Response::content(0, b"22.3 C"),
        _ => Response::error(Code::NOT_FOUND, "no such resource"),
    }
}

/// The gateway sends one CoAP message in each POST.
async fn coap(headers: HeaderMap, body: Bytes) -> (StatusCode, Vec<u8>) {
    let token = std::env::var("COAP_TOKEN").unwrap_or_default();
    let sent = headers.get("authorization").map_or(&b""[..], |v| v.as_bytes());
    if token.is_empty() || !bool::from(sent.ct_eq(format!("Bearer {token}").as_bytes())) {
        return (StatusCode::UNAUTHORIZED, Vec::new());
    }
    // The gateway cuts large answers into blocks.
    let policy = Policy { block_szx: None, ..Policy::default() };
    let reply = match accept(&body, &policy) {
        Incoming::Request(request) => request.context.reply(&handle(&request), &policy, 1),
        Incoming::Reply(bytes) => bytes,
        _ => Vec::new(),
    };
    let status = if reply.is_empty() { StatusCode::NO_CONTENT } else { StatusCode::OK };
    (status, reply)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let app = Router::new().route("/", post(coap));
    if std::env::var("AWS_LAMBDA_RUNTIME_API").is_ok() {
        return lambda_http::run(app).await;
    }
    let port = std::env::var("PORT").unwrap_or("8080".into());
    let listener = tokio::net::TcpListener::bind(format!("0.0.0.0:{port}")).await?;
    Ok(axum::serve(listener, app).await?)
}
```

</details>

### 2. Upload it

| Platform | TypeScript | Python | Rust |
|---|---|---|---|
| AWS Lambda, with a function URL | Zip `app.mjs` and `node_modules`. Handler `app.handler` | Zip `main.py` and [the packages for Linux](#python-on-lambda). Handler `main.handler` | [`cargo lambda build --release`](https://www.cargo-lambda.info) |
| Google Cloud Run | `--function coap --base-image nodejs22`, and the two lines [below](#google-cloud-run) | `--function coap --base-image python313`, with `coap-verified` and `functions-framework` in `requirements.txt` | A container. The program reads `PORT` |
| Azure Functions | [Register `azure`](#azure-functions) | [Register `app`](#azure-functions) | Not tried |
| Cloudflare Workers | `npx wrangler deploy worker.mjs --name coap-function --compatibility-date 2026-01-01`, then `npx wrangler secret put COAP_TOKEN --name coap-function` | Not available | Not tried |

The platform must let the gateway in without a login of its own, because `COAP_TOKEN` protects the function. On Lambda that is the
function URL with the type `NONE`, on Cloud Run `--allow-unauthenticated`.

#### Python on Lambda

The package contains compiled code. If you install it on a Mac or on Windows, Lambda can't load it. This gets the files for
Lambda on Arm. For Intel, write `manylinux2014_x86_64`:

```bash
pip install --platform manylinux2014_aarch64 --only-binary=:all: --target package coap-verified
```

#### Google Cloud Run

Save the token in Secret Manager as `coap-token`. Node.js also needs `"main": "app.mjs"` in `package.json`, and
`npm install @google-cloud/functions-framework`.

```bash
gcloud run deploy coap-function --source . --function coap --base-image nodejs22 --allow-unauthenticated --set-secrets COAP_TOKEN=coap-token:latest
```

#### Azure Functions

The address is then `https://YOUR-APP.azurewebsites.net/api/coap`. In Node.js, `"main"` in `package.json` is this file:

```js
// function.mjs
import { app } from '@azure/functions';
import { azure } from './app.mjs';

app.http('coap', { methods: ['POST'], authLevel: 'anonymous', handler: azure });
```

```python
# function_app.py
import azure.functions as func
from main import app as coap

app = func.FunctionApp(http_auth_level=func.AuthLevel.ANONYMOUS)


@app.route(route="coap", methods=["POST"])
async def coap_http(req: func.HttpRequest) -> func.HttpResponse:
    return await coap.azure_function(req)
```

### On AWS: all of it with one script

This makes a network, a load balancer, two gateways from the public image and a Lambda function, about 36 resources. You need
[OpenTofu](https://opentofu.org/docs/intro/install), the AWS CLI, Node.js 20, and an AWS login that can create IAM roles.
No Rust and no Docker.

```bash
git clone https://github.com/adarrshpaul/coap-verified
cd coap-verified
aws login
sh deploy/aws/setup.sh
```

It asks for the region, the names of your devices and the number of gateways. Then it shows what it will make and what that
costs, about $38 to $50 a month, and it waits for `yes`. Your code is [`deploy/function/app.mjs`](deploy/function/app.mjs).
After a change, run the script again. `sh deploy/aws/setup.sh destroy` removes everything.

### 3. Start the gateway

On any Linux server with Docker, Intel or Arm. Open UDP port 5684 in its firewall. `COAP_TARGET` is the full address of your function. Each device has its own key, for example from
`openssl rand -hex 16`:

```bash
docker run -d --restart unless-stopped -p 5684:5684/udp -e COAPS_LISTEN=0.0.0.0:5684 -e COAP_TARGET=https://YOUR-FUNCTION/ -e COAP_TOKEN -e COAP_DEVICES public.ecr.aws/z1r5e1u1/coap-gateway:0.3.0
```

`-e COAP_TOKEN` without a value takes it from your shell, so it is not in the command. `COAP_DEVICES` is JSON:
`{"sensor-1":"<32 hex digits>"}`. Then ask your function from a computer with libcoap 4.3.5 or later:

```bash
coap-client -m get -u sensor-1 -k 0xKEY coaps://YOUR-SERVER/temperature
```

For two gateways with a load balancer on AWS or Google Cloud, use the [OpenTofu modules](deploy). They can also make the function. To use yours,
set `function_url` and `function_token`.

### Or no function: your own server on a VM

All three packages can receive UDP with DTLS themselves, for example on EC2, Compute Engine or an Azure VM. Then you need no gateway:
[`serveDtls`](bindings/typescript/README.md#dtls) in TypeScript, [`serve_dtls`](bindings/python/README.md#dtls) in Python, and
[`examples/dtls.rs`](examples/dtls.rs) in Rust. One server is simple. With several, use the gateways, because they share the sessions.

### What we tested

On 2026-12-29, we took the code of this section and the published 0.3.0 packages. A libcoap device sent encrypted requests through the
gateway to all 11 combinations of language and platform, all on one computer. Google's framework and the runtime of Workers
were real. Lambda and Azure got sample events. We did not run the upload commands and `docker run` of this section. The
[results from real cloud accounts](docs/CLOUD.md#results) come from the OpenTofu module for AWS and from the Worker.

## What "verified" means here, and what it doesn't

Programs that we didn't write check this code. libcoap reads the same random bytes as our parser, the Kani model checker
proves 7 properties, Eclipse Californium runs its 46 ETSI tests, and clients such as aiocoap, lakers and Mbed TLS talk to
our servers. Everything runs on GitHub, where you can read the logs.

It is **not** formally verified as a whole. The proofs cover parsing of short messages, number encoding and the OSCORE
replay window; [the evidence page](docs/EVIDENCE.md#what-the-proofs-cover) says exactly which inputs. No independent
expert has reviewed the code, and we know of nobody who uses it in production. Only AWS and Cloudflare Workers have seen a
[real run](docs/CLOUD.md#results), both short, and Workers without direct UDP. Azure and Google Cloud have not.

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
| Group OSCORE | Part: no key distribution | Yes, not yet released | Part | – | – |
| EDHOC | Part: method 3, suite 2 | – | Part | – | – |
| DTLS | 1.2 and 1.3 | Yes | Part | 1.2 | 1.2 and 1.3 |
| TCP | Yes, in Rust | Yes | Yes | Part | Yes |
| Resource Directory | Yes | Part | Yes | – | – |
| Access tokens (ACE) | Part: OSCORE profile | – | – | – | – |
| DNS over CoAP | Part: no discovery | – | – | – | – |
| Handlers for cloud functions | Yes | – | – | – | – |
| Model-checking proofs | Part: 7, for short inputs | – | – | – | – |

"–" means that we found nothing in the project's documentation or source. [The full table](docs/COMPARISON.md) has 31 rows, coap-rs
and Zephyr, the sources, and advice on which one to use. If you need something with years of production use, it isn't ours.

### What "Part" means here

| | What works | What's missing |
|---|---|---|
| Group OSCORE | Group and pairwise mode with ES256 signatures, tested with aiocoap. Rust only | Key distribution: your program gives each member the keys. Other algorithms, such as Ed25519 |
| EDHOC | Method 3 with cipher suite 2, works with lakers. Rust only | Signature keys, X.509 certificates, other suites, roles in the reverse order, external authorization data. Each side must know the other's credential first |
| Access tokens (ACE) | Authorization server, client and device with the OSCORE profile, in all three languages | Introspection, devices without a clock, signed tokens, JSON, the DTLS profile. In TypeScript and Python, logins stay in one process, so not in cloud functions |
| DNS over CoAP | Client and forwarder, in all three languages | Discovery with SVCB records, and Observe |
| Model-checking proofs | 7 properties: parsing of short messages, number encoding, the OSCORE replay window | No proofs of the server, client, cryptography or gateway. These have tests and fuzzing |

### Where libcoap does more

If you need one of these, use [libcoap](https://github.com/obgm/libcoap):

- **Small devices.** Here only a server works without a heap. The client, OSCORE and EDHOC need one, and nothing has run on a
  real chip.
- **A WebSocket server.** TypeScript and Python have a client. A server runs only inside Cloudflare Workers or Azure Web
  PubSub, from the TypeScript package. In Rust you get `Connection::new_ws` and bring the WebSocket yourself.
- **TCP and Q-Block in every package.** Here they're in Rust only, not in TypeScript, Python or the gateway.
- **Long tokens.** They work on all transports, but our client doesn't use them by itself.
- **DTLS with raw public keys.** Not supported. Certificates must be ECDSA, and shared keys work with DTLS 1.2 only.
- **Server names (SNI), withdrawn certificates, keys in hardware, command-line programs, observations that survive a
  restart.** None of these here.
- **Group OSCORE with Ed25519 and X.509**, in libcoap's development branch.

**[The work list](docs/LIBCOAP-GAPS.md)** says for each gap what libcoap has, what to build and when it's done. Take one in
[issue 55](https://github.com/adarrshpaul/coap-verified/issues/55).

Each RFC has its own line, with what is missing, in [RFC coverage](docs/RFC-COVERAGE.md).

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
| Google Cloud Run functions | `app.node` | [`app.cloud_function` in a function](#1-write-the-function) | unit tests with sample requests |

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
| `connection` | `alloc` | CoAP over TCP, TLS, and WebSockets (RFC 8323). [Example with TLS](examples/tls) |
| `dtls` | feature `dtls`, Rust 1.89 | DTLS 1.2 and 1.3 with certificates, 1.2 with shared keys, Connection IDs. Client and server for many devices |

[`examples/udp_server.rs`](examples/udp_server.rs) is a full server that uses only the standard library.
[`examples/client.rs`](examples/client.rs) is a command-line client, and [`examples/dtls.rs`](examples/dtls.rs) has both with DTLS.
[`examples/secure_server.rs`](examples/secure_server.rs) adds OSCORE and Observe. There is also a complete
[proxy](examples/proxy.rs), [directory](examples/directory.rs), [DNS forwarder](examples/dns.rs),
[door with access tokens](examples/ace.rs) and [device that forgets everything at a restart](examples/renew.rs).

In TypeScript and Python there is also a client (including `coap+ws://` and `coaps+ws://` WebSockets — Node 22+ for TypeScript, `pip install 'coap-verified[ws]'` for Python), and a proxy, a directory, access tokens, DNS over CoAP and the data formats:
see the guide of the [TypeScript](bindings/typescript/README.md#client) and the [Python](bindings/python/README.md#client)
package. Over WebSockets, a request fails with `timeout` after 60 seconds without an answer, and a dead connection is found with CoAP Pings. The `timeout` option changes the time. TCP, Q-Block, EDHOC and groups are only in Rust.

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
