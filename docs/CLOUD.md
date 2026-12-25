# CoAP in the cloud: which way to choose

A device talks CoAP over UDP and changes its address when it sleeps or moves. Load balancers and serverless platforms
do not expect that. This page says what we recommend, what we built for it, and what is missing.

**Nothing here has run in a real cloud account yet.** The tests use the real programs on one computer, emulators and
mock cloud APIs. [You can help with that](#test-it-in-your-account).

## What to use

| You want | Use | Know this first |
|---|---|---|
| UDP without servers, and one place for the state of each device | **Cloudflare Workers with one Durable Object for each device**: [`worker-devices.mjs`](../examples/typescript/worker-devices.mjs). Our recommendation for serverless | UDP for Workers is a public beta and needs a paid Spectrum plan. No DTLS, so devices need OSCORE. A Worker cannot send UDP first, so a sleeping device must ask for its commands |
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
The others ignore a new gateway until their next DNS lookup, which takes about 5 seconds and the time that DNS needs. If the owner stops, its devices
make a new session. A device without Connection IDs must reach the same gateway each time.

**Several functions, one device (OSCORE).** `SecureApp` saves "this command is taken" with a compare-and-swap **before**
it runs your handler. So a command runs at most one time, also if five copies start at the same moment, and no two
functions use the same encryption number. There are stores for Durable Objects, DynamoDB, Azure Tables and Firestore.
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
| A server is killed | Built. DTLS: new session. OSCORE: continues | Real programs: `cluster.py`. Simulated |
| A server stops for an update | Part: it finishes its running requests. **Sessions do not move to another gateway** | DTLS sessions cannot be exported from our OpenSSL setup. A move would also send their keys over the network |
| Servers are added or removed | Built: `route::select` moves only the devices of that server | Test in `src/route.rs` |
| One device sends too much | Built: limits for each address, and one object for each device | `memory_limits`; not measured in a cloud |
| A device is removed while it is connected | Built: `COAP_REVOKED_FILE`, read each 2 seconds. OSCORE: at once | Real programs: `secure.py`. Simulated |
| Large answers to a stolen address | Built with Echo: small answers until the new address is proven | `cid.py`. RFC 9853 does the same inside DTLS, and OpenSSL does not have it |
| The answer leaves from the wrong address of the server | Built | `gateway/src/net.rs`, with four addresses on Linux in CI |
| Proxies without state (RFC 8974) | **Not built.** We have no forwarding proxy | Long tokens themselves work |

### Cloudflare Workers

| Problem | Status | Evidence |
|---|---|---|
| A flow ends, or moves to another data center | Built: the state is in the Durable Object | Local Workers runtime: `worker_devices.mjs` |
| Limit of calls in one flow (50 or 10,000) | Built: `maxRequests` ends the flow early, 900 by default. **On the Free plan set 40** | Local runtime, with a limit of 3 |
| About 1,000 requests each second for one object | Avoided: one object for each device, none for all | Not measured |
| False names create objects | Built: the Worker asks `isKnown` first | Unit test |
| Messages above 1,200 bytes | Blocks of 1,024 bytes fit. The Worker logs larger answers | Unit test |
| 128 MB of memory for all flows | Limits for uploads and requests in each flow | Unit tests; not measured |
| Commands for a sleeping device over WebSocket with hibernation | **Not built.** CoAP over WebSocket works while the connection is open | |

### AWS Lambda, Azure Functions, Google Cloud

| Problem | Status | Evidence |
|---|---|---|
| A slow start, and the device repeats its command | Built: the gateway answers the repetition. With OSCORE the store does it too | Emulator: 4 copies at the same time run one time |
| Two functions use the same encryption number | Built | Emulator: 10 commands at the same time. Simulated |
| The platform has no free instance (HTTP 429) | Built: 5.03 with a different Max-Age of 5 to 30 seconds for each device. Not for HTTP 503, because the function may have run | Unit test |
| Commands from a queue run again after a crash | Your code: use `request.id` as the key | |
| CoAP over WebSocket on API Gateway or Azure Web PubSub | **Not built.** Both need a second design for connections and for the order of messages | |
| Batches of measurements to Kinesis, Event Hubs or Pub/Sub, and bridges to IoT Core, IoT Hub or BigQuery | **Not built**, to keep this a protocol library. Your handler can call these services, one time for each message | |
| A measurement costs one function call | **Open.** For many small messages, a server is cheaper than a function | |
| Uploads in blocks, and Observe, inside OSCORE with a shared store | **Not built.** A message must fit into one packet | |
| `SecureApp` for Python | **Not built** | |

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

**Cloudflare** needs a zone with a Spectrum plan that permits UDP for Workers. Use two names that no real device has:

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

We add each result to this page, with its date and commit.

| Cloud | Date | Commit | Result |
|---|---|---|---|
| none yet | | | |
