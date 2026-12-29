# Deploy

```text
device ──DTLS/UDP──▶ coap-gateway ──HTTPS──▶ your function
                     AWS, Google Cloud,       AWS, Google Cloud, Azure
                     Azure or any server      or Cloudflare
```

> **Only the AWS module has run in a real cloud account**, for two short tests ([results](../docs/CLOUD.md#results)). The
> other tests use mock cloud APIs. Try the modules in a test account first, and read the plan before you apply it. They
> create resources that cost money.

[Which cloud to choose, and what is missing](../docs/CLOUD.md). For serverless UDP we recommend Cloudflare, which needs no
gateway but has no DTLS.

## AWS in one command

```bash
aws login
```

```bash
sh deploy/aws/setup.sh
```

The script needs OpenTofu 1.9, the AWS CLI 2 and Node.js 20, and no Rust or Docker. It asks three questions (region, device
names, number of gateways), writes them to `deploy/aws/terraform.tfvars`, builds `function/app.mjs` with the published npm
package, and shows the plan. It makes nothing until you type `yes`. Your AWS login must be able to create IAM roles:
`PowerUserAccess` cannot, and the script then stops before it makes anything.

| After that | Command |
|---|---|
| Change your code or a setting, then update | `sh deploy/aws/setup.sh` |
| Test with about 60 requests (needs libcoap 4.3.5 or later) | `sh deploy/aws/setup.sh check` |
| Remove all of it | `sh deploy/aws/setup.sh destroy` |

With 2 gateways it costs about $50 a month, with 1 about $38, plus traffic. These are AWS list prices for `us-east-1` on
29 December 2026: a load balancer, the containers, their public addresses and 3 secrets. Each costs money also without devices.

## The gateway image

`public.ecr.aws/z1r5e1u1/coap-gateway:0.3.0`, for Intel and Arm, readable without a login. The same image is on
`ghcr.io/adarrshpaul/coap-gateway:0.3.0`. Run it on any server with Docker:

```bash
docker run -d --restart unless-stopped -p 5684:5684/udp -e COAPS_LISTEN=0.0.0.0:5684 -e COAP_TARGET=https://YOUR-FUNCTION/ -e COAP_TOKEN -e COAP_DEVICES public.ecr.aws/z1r5e1u1/coap-gateway:0.3.0
```

| Setting | Meaning |
|---|---|
| `COAPS_LISTEN` | Where devices connect, with DTLS. Open this UDP port |
| `COAP_DEVICES` | Each device and its key: `{"sensor-1":"<32 hex digits>"}` |
| `COAP_TARGET` | Address of your function |
| `COAP_TOKEN` | Secret that the gateway sends to the function |
| Port 9090 | `/healthz`, `/readyz` and `/metrics`. Do not open it to the internet |

`docker run --rm public.ecr.aws/z1r5e1u1/coap-gateway:0.3.0 --help` shows all settings, for example X.509 certificates,
routes to several functions and clusters of gateways.

## Start with one cloud

One cloud for the gateway and the function is less to operate, to pay for and to secure. Add a second cloud when
you need one of its services. A route does that. You do not need a private network between the clouds.

## The steps by hand

The script does these steps for AWS. Use them for Google Cloud and Azure.

## 1. Write your function

Edit [`function/app.mjs`](function/app.mjs). The same file runs on each cloud.

```bash
(cd bindings/typescript && npm ci && npm run build)
```

```bash
(cd deploy/function && npm ci && npm run build)
```

## 2. Get the gateway image

The modules use the public image above. The release workflow tests it with libcoap before it uploads it. You can also build [`gateway/Dockerfile`](../gateway/Dockerfile) yourself and push it to a
registry that your cloud can read. The AWS module needs an Arm image.

## 3. Apply

```bash
cd deploy/aws && tofu init
```

```bash
tofu apply -var region=eu-west-1 -var 'devices=["sensor-1"]'
```

Google Cloud also needs `-var project=...`, and Azure needs `-var subscription_id=...`. Then show the device keys and test:

```bash
tofu output -json device_keys
```

```bash
coap-client -m get -u sensor-1 -k 0xKEY coaps://ENDPOINT/me
```

This needs `coap-client` from libcoap 4.3.5 or later. An older one, for example from Ubuntu 24.04, cannot read a key in hex:
it sends a wrong key and gets no answer.

**The OpenTofu state holds the device keys and tokens.** Before you use this for real devices, configure an encrypted
remote backend, or OpenTofu state encryption.

### Encryption up to the function

DTLS ends at the gateway. With `-var oscore=true`, the devices also encrypt for the function (RFC 8613), and the module
makes a table for the sequence numbers. The gateway then cannot read the requests or see their paths, so all of them use
the route `/`. Show the keys with `tofu output -json oscore_keys`. A message must fit into one packet.

**Never delete a record of that table, and never restore a backup of it.** To replace a device, give it a new name.

## What each module makes

| | AWS | Google Cloud | Azure | Cloudflare |
|---|---|---|---|---|
| Gateway | Fargate, 2 tasks, 2 zones | 2 VMs with automatic repair | Container Instances, **1 instance** | not needed: [Workers receive UDP](../examples/typescript/worker-devices.mjs) |
| UDP entry | Network Load Balancer | passthrough load balancer | public address | |
| Function | Lambda | Cloud Run function | Functions (Flex Consumption) | Worker |
| Secrets | Secrets Manager | Secret Manager | secure environment variables | Worker secret |
| New or removed device | new tasks start | read each minute, no restart | container starts again | |

For high availability, use AWS or Google Cloud for the gateway. The Azure module has one instance.

## Functions on other clouds

A Cloudflare Worker as the function, with the gateway on AWS:

```bash
(cd deploy/function && npx wrangler deploy && npx wrangler secret put COAP_TOKEN)
```

Put the same token in a `*.tfvars` file, which git ignores here, or in the `TF_VAR_function_token` variable:

```hcl
function_url   = "https://coap-function.YOU.workers.dev/"
function_token = "..."

# The longest path wins. The other paths go to function_url.
extra_routes = [
  { path = "/telemetry", url = "https://FUNCTION.run.app/", token = "..." },
]
```

## Operation

- **Metrics:** `http://GATEWAY:9090/metrics`, only from inside the network. Look at `coap_responses_total{class="5xx"}`,
  `coap_overloaded_total`, `coap_rate_limited_total` and `coap_handshake_failures_total`.
- **An instance stops for an update:** with a cluster, it gives the sessions that use Connection IDs to another gateway. The
  platform must wait `COAP_DRAIN` (20 seconds) and 10 more after SIGTERM. The modules for AWS and Google Cloud wait 40.
- **An instance crashes, or a device has no Connection ID:** its devices must make a new DTLS session. Their CoAP library must do that after a timeout. A
  request that was in progress can run a second time on the new instance, so make handlers safe to repeat. With
  `oscore = true` it does not run a second time.
- **Scaling on AWS:** the load balancer can send devices to another task when tasks start, stop or change health. Those
  devices keep their session if they use DTLS Connection IDs (RFC 9146) and the old task still runs: the gateways send the
  packets to the right one. Without that, they need a new session. `coap_cluster_peers` must be the number of other
  gateways, and `coap_forwarded_total` counts these packets.
- **Network address translation:** if a router gives a sleeping device a new port, the session continues if the device uses
  DTLS Connection IDs, also with several gateways. `coap_address_changes_total` counts the
  sessions that moved. Each device with a DTLS session has its own `COAP_RATE`. New devices behind one address, or
  in one IPv6 network (/64), share one. In a cluster, the packets of a device that go to another gateway share one more until the
  first answer.
- **Hundreds of devices at the same moment**, for example after a power cut, need [a larger `net.core.rmem_max`](../README.md#the-gateway).
  The Google Cloud module sets it. A container on AWS Fargate or Azure Container Instances usually cannot, so use more gateways
  there. We did not measure this in a cloud.
- **Memory:** each session needs about 95 KB. All other limits together need about 550 MB. The AWS and Azure
  modules permit 2,000 sessions with 1 GB. For more, raise the memory and `COAP_MAX_SESSIONS` together. After an update, one gateway
  can have the sessions of all others, but these need only 4 KB each.
- **Many devices:** the secret stores of AWS and Google Cloud have a limit of 64 KiB, about 1,000 devices with keys. For more, run
  the gateway with X.509 certificates (`COAP_TLS_*`). The modules do not set that up. To refuse a certificate
  before it ends, put its name into the file `COAP_REVOKED_FILE`. The gateway reads it each 2 seconds and closes the session.

## Not included

Queues, databases, dashboards, device provisioning, firmware updates and automatic scaling. This is no replacement for a
device management service such as AWS IoT Core or Azure IoT Hub.
