# CoAP in the cloud: which way to choose

A device talks CoAP over UDP and changes its address when it sleeps or moves. Load balancers and serverless platforms
do not expect that. This page says what we recommend, what we built for it, and what is missing.

**Only AWS and the Cloudflare Worker have run in a real cloud account, the Worker not with direct UDP** ([results](#results)). The other tests use the real programs on one computer, emulators and
mock cloud APIs. [You can help with that](#test-it-in-your-account).

## What to use

| You want | Use | Know this first |
|---|---|---|
| UDP without servers, and one place for the state of each device | **Cloudflare Workers with one Durable Object for each device**: [`worker-devices.mjs`](../examples/typescript/worker-devices.mjs). Our recommendation for serverless | UDP for Workers is a public beta and needs a paid Spectrum plan. No DTLS, so devices need OSCORE. A Worker cannot send UDP first. To push commands to a quiet device, use a WebSocket (`sockets: true`) |
| DTLS, or a cloud where you already are | [`coap-gateway`](../deploy) on **AWS** or **Google Cloud**, and a function on any cloud | The gateway is a container or VM that runs all the time |
| Azure | The same gateway, but the module has **one instance** | No second instance if it stops. The gateway on another cloud can call an Azure function |

Lambda, Azure Functions and Cloud Run do not accept UDP. For them the gateway is the workaround, not a choice.

## How it works

**The network never decides who a device is.** The routing key is the DTLS Connection ID or the OSCORE key ID, which stay
the same when the address changes. `coap_verified::route` reads it without a key. It is only a hint: anybody can write
one, so the server still checks the encryption.

**Several gateways.** Each gateway puts its own number into the Connection IDs that it gives out. If a packet arrives at
the wrong gateway, that one sends it to the owner, and the answer goes back the same way. Set `COAP_CLUSTER_PEERS`,
`COAP_CLUSTER_LISTEN` and `COAP_CLUSTER_KEY`; the AWS and Google Cloud modules do it. A gateway accepts messages only
from the addresses in this list, so give the address that each gateway sends from. The AWS module permits 4 gateways.
The others ignore a new gateway until their next DNS lookup, which takes about 5 seconds and the time that DNS needs. If the owner crashes, its
devices make a new session. A device without Connection IDs must reach the same gateway each time.

**Updates of a gateway.** A gateway that gets SIGTERM gives its DTLS sessions with Connection IDs to the newest other
gateway, encrypted with a key from `COAP_CLUSTER_KEY`. The devices keep their session; a packet can get lost in that moment. The new gateway has place for 10 times
`COAP_MAX_SESSIONS` of them. It also gets the last answers, so
a repeated command does not run again. An upload in blocks that is not complete gets 4.08, and the device must start it
again. Sessions without Connection IDs end, and so do all sessions if there is no other gateway.

**Large downloads.** A function always returns the whole answer. The gateway keeps an answer to GET above 16 KB until the device
has its last block, or until it asks for nothing for 4 minutes. So the function runs one time for each download. All open
downloads together have 64 MB, and equal files count one time. Without place, a device gets 5.03, and Max-Age says when to
try again. For smaller answers, and for FETCH, the function runs again for each block. It also does if a device without
encryption gets a new address or port, because the gateway does not know that it is the same one.

**Several functions, one device (OSCORE).** `SecureApp` saves "this command is taken" with a compare-and-swap **before**
it runs your handler. So a command runs at most one time, also if five copies start at the same moment, and no two
functions use the same encryption number. TypeScript and Python have it, and can
share one store. Large uploads and Observe work too. There are stores for Durable Objects (TypeScript), DynamoDB, Azure Tables and Firestore.
If a function stops in the middle, nobody knows if the command ran. The device then gets 5.03 and the command does not
run again. `request.id` is the same for each copy of a command: give it to your database as the idempotency key.

```bash
tofu apply -var oscore=true ...   # in deploy/aws, deploy/gcp or deploy/azure
```

**Never delete or restore the records of a store.** Old numbers with the same keys break the encryption. For the same
reason, do not use a store that copies data to a second region with a delay.

## What we built, and what we did not

"Simulated" is [`tests/cluster.rs`](../tests/cluster.rs): 4 servers, pauses, crashes, new addresses and a device that is
removed. "Real programs" means that the finished programs ran, on one computer.

### Load balancing

| Problem | Status | Evidence |
|---|---|---|
| Read the routing key from a packet | Built | `src/route.rs`; fuzzed |
| A device gets a new address in the middle of an upload | Built | Real programs: `cluster.py`, `cid.py` |
| Each packet goes to a different server | Built | Real programs: `cluster.py`. Simulated |
| A server pauses, another takes over, the first wakes up | Built for OSCORE | Simulated. The test also shows that a store without compare-and-swap fails |
| A server is killed | Built. DTLS: new session, after up to 93 seconds, when CoAP stops to repeat a message. OSCORE: continues | Real programs: `cluster.py`. Simulated |
| A server stops for an update | Built for sessions with a Connection ID: they move to another gateway. Others make a new session | Real programs: `cluster.py update` replaces three gateways one after the other under 12 devices, with no new handshake and no number used two times. A packet can get lost at that moment, so the device must ask again, as CoAP does. `plant.py` replaces both gateways at the same moment under 300 sensors: each reading arrives one time |
| Servers are added or removed | Built: `route::select` moves only the devices of that server | Test in `src/route.rs` |
| Many devices download a file at the same moment | Built | 1,000 devices and 50 sensors on one computer, a file of 1 MB: all have it after a minute, the function ran 1,655 times, and each reading got its answer in 0.2 seconds or less. Unit tests in `gateway/src/target.rs` |
| One device sends too much | Built: limits for each address, and one object for each device | `memory_limits`; not measured in a cloud |
| A device is removed while it is connected | Built: `COAP_REVOKED_FILE`, read each 2 seconds. OSCORE: at once | Real programs: `secure.py`. Simulated |
| Large answers to a stolen address | Built with Echo: small answers until the new address is proven | `cid.py`. RFC 9853 does the same inside DTLS, and OpenSSL does not have it |
| The answer leaves from the wrong address of the server | Built | `gateway/src/net.rs`, with four addresses on Linux in CI |
| Proxies without state (RFC 8974) | **Not built.** Our forwarding proxy (`proxy`) keeps its open requests in memory | Long tokens and `stateless` work: `extended_tokens`, `src/stateless.rs` |

### Cloudflare Workers

| Problem | Status | Evidence |
|---|---|---|
| A flow ends, or moves to another data center | Built: the state is in the Durable Object | Local Workers runtime: `worker_devices.mjs` |
| Limit of calls in one flow: 10,000, or on the Free plan 50 and 1,000 more to services of Cloudflare | Built: `maxRequests` ends the flow early, 900 by default. **On the Free plan set 40**: we do not know which of the two limits counts for Durable Objects | Local runtime, with a limit of 3 |
| About 1,000 requests each second for one object | Avoided: one object for each device, none for all | Not measured |
| False names create objects | Built: the Worker asks `isKnown` first | Unit test |
| Messages above 1,200 bytes | Blocks of 1,024 bytes fit. The Worker logs larger answers | Unit test |
| 128 MB of memory for all flows | Limits for uploads and requests in each flow | Unit tests; not measured |
| Commands for a sleeping device over WebSocket with hibernation | Built: `DeviceSockets`, `sockets: true` in the `DeviceRouter`, and `SecureApp.notify` | Local Workers runtime: `worker_sockets.mjs`, with 12 quiet seconds. We did not see from outside if the object really slept |

### AWS Lambda, Azure Functions, Google Cloud

| Problem | Status | Evidence |
|---|---|---|
| A slow start, and the device repeats its command | Built: the gateway answers the repetition. With OSCORE the store does it too | Emulator: 4 copies at the same time run one time |
| Two functions use the same encryption number | Built | Emulator: 10 commands at the same time. Simulated |
| The platform has no free instance (HTTP 429) | Built: 5.03 with a different Max-Age of 5 to 30 seconds for each device. Not for HTTP 503, because the function may have run | Unit test |
| Commands from a queue run again after a crash | Your code: use `request.id` as the key | |
| CoAP over WebSocket on Azure Web PubSub | Built: `WebPubSubDevices` puts messages in order and pushes changes | Only events with the form in the documentation. Not the real service |
| CoAP over WebSocket on AWS API Gateway | **Not possible.** It [closes a connection that sends binary frames](https://docs.aws.amazon.com/apigateway/latest/developerguide/websocket-api-develop-binary-media-types.html), and CoAP needs them. Use the gateway, or Workers | |
| Batches of measurements to Kinesis, IoT Core, Event Hubs, Pub/Sub or a Cloudflare Queue | Built: `Telemetry` in TypeScript and Python. The device gets 2.04 only after the service took its message. For BigQuery, use a BigQuery subscription of Pub/Sub. IoT Hub needs one connection for each device, so we use Event Hubs | Kinesis with an emulator, the Queue in the local runtime, the others with test clients |
| A measurement costs one function call | **Open** on Lambda, which gives one request to one instance, so nothing can be joined there. On Cloud Run and servers, `Telemetry` joins the requests that run at the same time. For many small messages, a server is cheaper than a function | |
| Uploads in blocks, and Observe, inside OSCORE with a shared store | Built: the blocks can reach different functions. `notify` sends a change if you have a way to the device, for example a WebSocket | Unit tests with several apps on one store |
| `SecureApp` for Python | Built, with the same records as TypeScript | Unit tests, a test in which both languages serve one device, and the emulators in CI |

## Test it in your account

We have no Azure or Google Cloud account for this project. If you have one, your result helps a lot. It costs money
while it runs, so remove it after the test. You need `tofu`, Node.js, Rust, `coap-client`, and a registry for the gateway
image: there is no public image yet, so you build it first.

1. Follow [`deploy/README.md`](../deploy/README.md) with a test account and `-var 'devices=["check-only"]' -var oscore=true`. Without the
   last one, the database is not tested.
2. Run the check in the folder of the module:

   ```bash
   python3 ../community/check.py azure
   ```

3. Read `coap-result.json`. It has no address, name or key. Paste it into a
   [new issue](https://github.com/adarrshpaul/coap-verified/issues/new?template=cloud-result.md), also if checks failed.
4. Remove everything:

   ```bash
   tofu destroy
   ```

**On AWS**, a new load balancer needs some minutes before it sends packets. In our run, the first check failed for this
reason, and both addresses answered about 5 minutes after the load balancer was made. If the first request gets no
answer, wait and run the check again. `tofu destroy` leaves the log group `/aws/lambda/coap-function`, which Lambda
makes itself. AWS keeps the three deleted secrets for 7 days.

**Cloudflare, push over a WebSocket.** This part does not use Spectrum. Build the package first (`npm ci && npm run build` in
`bindings/typescript`). Deploy the example as below, with a third name `push1` in the secret `DEVICES` (a name has at most 7 bytes), and set the secret
`COAP_TOKEN`. The check starts its encryption numbers at zero, so **each run needs a new key** for this name. Then run:

```bash
node tests/interop/worker_sockets.mjs https://YOUR-WORKER.workers.dev push1 "$KEY" "$COAP_TOKEN"
```

**Cloudflare, UDP** needs a zone on a Pro plan or higher with the paid Spectrum add-on. Pro and Business permit one UDP application
with a Worker for each zone. Use two names that no real device has:

```bash
cd examples/typescript && npx wrangler deploy -c wrangler.devices.toml
```

```bash
npx wrangler secret put DEVICES -c wrangler.devices.toml
```

The secret is `{"check1":"KEY","check2":"KEY"}`, with a new `openssl rand -hex 16` for each key. Make a Spectrum UDP
application for port 5683 with this Worker as its origin. Then send the check to its address:

```bash
node tests/interop/worker_devices.mjs 5683 "$DEVICES" coap.example.com
```

## Results

We add each result to this page, with its date and commit.

| Cloud | Date | Commit | Result |
|---|---|---|---|
| Cloudflare: Workers, Durable Objects. UDP to `coap-gateway` on one computer, HTTPS from there | 2026-12-25 | `43f68ee` | All 6 checks of `worker_devices.mjs` passed, two times. 40 requests one after the other: median 199 ms, slowest 242 ms, from one place |
| Cloudflare: push over a WebSocket on `workers.dev` | 2026-12-25 | `43f68ee` | All 8 checks of `worker_sockets.mjs` passed, one with 12 quiet seconds |
| Cloudflare: UDP directly to the Worker (Spectrum) | | | Not tested: needs a paid add-on |
| AWS (`us-east-1`): load balancer, two gateways on Fargate, Lambda, DynamoDB, with OSCORE | 2026-12-27 | `0161df8` | All 7 checks of `check.py` passed, after a first try that was too early (see above). 20 requests, each with a new session: median 2.1 s, slowest 2.4 s, from one place far from the region. One client address, so this did not test the work between the two gateways |
| AWS, the same parts, with the steps of [`AGENTS.md`](../AGENTS.md) | 2026-12-27 | `379e8e3`, gateway image from `0161df8` | All 7 checks of `check.py` passed on the first try, after 5 minutes of waiting. 20 requests, each with a new session: median 1.3 s, slowest 2.2 s. One client address again. Made in 3 minutes and removed in 5 |
| Azure, Google Cloud | | | Not tested |
