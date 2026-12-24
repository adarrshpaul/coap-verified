# Deploy

```text
device ──DTLS/UDP──▶ coap-gateway ──HTTPS──▶ your function
                     AWS, Google Cloud,       AWS, Google Cloud, Azure
                     Azure or any server      or Cloudflare
```

> **These modules have not run in a real cloud account yet.** The tests use mock cloud APIs. Try them in a
> test account first, and read the plan before you apply it. They create resources that cost money.

## Start with one cloud

One cloud for the gateway and the function is less to operate, to pay for and to secure. Add a second cloud when
you need one of its services. A route does that. You do not need a private network between the clouds.

## 1. Write your function

Edit [`function/app.mjs`](function/app.mjs). The same file runs on each cloud.

```bash
(cd bindings/typescript && npm ci && npm run build)
```

```bash
(cd deploy/function && npm ci && npm run build)
```

## 2. Get the gateway image

There is no public image yet. A tag such as `gateway-v0.3.0` makes the release workflow build one for Intel and Arm on
GitHub's registry. Make that package public, or build [`gateway/Dockerfile`](../gateway/Dockerfile) yourself and push
it to a registry that your cloud can read. The AWS module needs an Arm image.

## 3. Apply

```bash
cd deploy/aws && tofu init
```

```bash
tofu apply -var region=eu-west-1 -var image=ghcr.io/YOU/coap-gateway:0.3.0 -var 'devices=["sensor-1"]'
```

Google Cloud also needs `-var project=...`, and Azure needs `-var subscription_id=...`. Then show the device keys and test:

```bash
tofu output -json device_keys
```

```bash
coap-client -m get -u sensor-1 -k 0xKEY coaps://ENDPOINT/me
```

**The OpenTofu state holds the device keys and tokens.** Before you use this for real devices, configure an encrypted
remote backend, or OpenTofu state encryption.

## What each module makes

| | AWS | Google Cloud | Azure | Cloudflare |
|---|---|---|---|---|
| Gateway | Fargate, 2 tasks, 2 zones | 2 VMs with automatic repair | Container Instances, **1 instance** | not possible: no UDP |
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
- **An instance stops:** its devices must make a new DTLS session. Their CoAP library must do that after a timeout. A
  request that was in progress can run a second time on the new instance, so make handlers safe to repeat.
- **Scaling on AWS:** the load balancer can send devices to another task when tasks start, stop or change health. Those
  devices also need a new session. This includes each deployment and each change of the device list.
- **Network address translation:** if a router gives a sleeping device a new port, the session continues if the device uses
  DTLS Connection IDs (RFC 9146) and its packets reach the same gateway instance. With more than one instance, the load
  balancer can choose a different one. Then the device needs a new session. `coap_address_changes_total` counts the
  sessions that moved. All devices behind one address share `COAP_RATE`.
- **Many devices:** the secret stores of AWS and Google Cloud have a limit of 64 KiB, about 1,000 devices with keys. For more, run
  the gateway with X.509 certificates (`COAP_TLS_*`). The modules do not set that up. There is no revocation list for
  certificates, so give them a short life.

## Not included

Queues, databases, dashboards, device provisioning, firmware updates and automatic scaling. This is no replacement for a
device management service such as AWS IoT Core or Azure IoT Hub.
