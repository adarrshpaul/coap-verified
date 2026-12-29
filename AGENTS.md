# Guide for AI assistants

A person gave you this repository and wants to try coap-verified or put it into their cloud. To change the code, read
[`CONTRIBUTING.md`](CONTRIBUTING.md) instead.

## Rules

1. **Start on their computer.** It is free, and it shows if the library fits before they pay for anything.
2. **Ask before you create something in a cloud.** Show the account, the region, the plan and what it costs for a day and
   for a month. Look up the prices of today for that region. Then wait for a clear yes.
3. **Never show secrets in the chat:** no `tofu output`, no device keys, no tokens, no `terraform.tfstate`, no
   `terraform.tfvars`. The keys that `try.sh` prints are new each time and work only on that computer.
4. **The person signs in**, not you. Do not ask for a password or an access key.
5. **Remove a test when it is done**, and say what is left. Never delete the OSCORE table of real devices, and never
   restore a backup of it.
6. **Say what is not proven.** No independent expert has reviewed the code. [`docs/CLOUD.md`](docs/CLOUD.md#results) says
   which clouds have had a real run.

## 1. Try it on this computer

```bash
deploy/local/try.sh
```

It names the tools that are missing. The first build takes some minutes. It starts a function and the gateway, prints two
commands to send from another terminal, and runs until it is stopped. `/me` must answer `sensor-1`.

The person's own code goes into [`deploy/function/app.mjs`](deploy/function/app.mjs). The same file runs on each cloud.

## 2. Choose a cloud

| | What runs | Costs money while nothing happens |
|---|---|---|
| Cloudflare, as a test | A Worker, and the gateway on this computer | No |
| AWS | [`deploy/aws`](deploy/aws): load balancer, 2 gateways, Lambda | Yes: load balancer, containers, public addresses, secrets |
| Google Cloud | [`deploy/gcp`](deploy/gcp): load balancer, 2 VMs, function | Yes: load balancer, VMs, disks, public addresses |

[`docs/CLOUD.md`](docs/CLOUD.md#what-to-use) helps to choose, also for Azure and for UDP directly to a Worker.

## 3a. Cloudflare

The person signs in with `npx --yes wrangler@4 login`. The token stays in a file that git ignores:

```bash
(cd bindings/typescript && npm ci && npm run build) && (cd deploy/function && npm ci)
```

```bash
mkdir -p target && (umask 077; echo "COAP_TOKEN=$(openssl rand -hex 24)" > target/worker.env)
```

```bash
(cd deploy/function && npx --yes wrangler@4 deploy --secrets-file ../../target/worker.env)
```

Stop `try.sh` first: it uses the same ports. Then start the gateway on this computer, with the address that the last command printed:

```bash
cargo build --release -p coap-gateway
```

```bash
(. target/worker.env; export COAP_TOKEN; COAP_TARGET=https://ADDRESS/ COAPS_LISTEN=127.0.0.1:5684 \
  COAP_DEVICES='{"sensor-1":"000102030405060708090a0b0c0d0e0f"}' target/release/coap-gateway)
```

```bash
coap-client -m get -u sensor-1 -k 0x000102030405060708090a0b0c0d0e0f coaps://127.0.0.1/me
```

That key is only for this test. Remove the Worker with `npx --yes wrangler@4 delete` in `deploy/function`. For real devices, the
gateway must run on a server: use AWS or Google Cloud with `function_url`, see [`deploy/README.md`](deploy/README.md).

## 3b. AWS or Google Cloud

1. **Tools:** `tofu`, `python3`, `coap-client` from **libcoap 4.3.5 or later with OpenSSL**, and `aws` or `gcloud`. Check them
   now: the check in step 8 needs them, and at that time the cloud costs money already.
2. **Account:** the person signs in, you show them the account, and they say if it is the right one.
   - AWS: `aws login --profile NAME`. OpenTofu may not read this login itself. So put this line before `aws sts
     get-caller-identity` and before each `tofu` command, in the same shell. These keys end after a short time.

     ```bash
     unset AWS_PROFILE; eval "$(aws configure export-credentials --profile NAME --format env)"
     ```

   - Google Cloud: `gcloud auth login` and `gcloud auth application-default login`. OpenTofu uses the `project` of step 5,
     not the one of `gcloud config`.
3. **Gateway image:** use `public.ecr.aws/z1r5e1u1/coap-gateway:0.3.0`. It is public, for Arm and Intel. If the person wants
   their own, without Docker: fork this repository, turn on Actions in the fork, push the tag `gateway-v0.3.0`, and make the package
   `coap-gateway` public. AWS needs an Arm image; this way makes one for Arm and one for Intel. Ask before each of these
   steps. Do not use the image of somebody they do not know.
On AWS, `sh deploy/aws/setup.sh` does steps 4 to 7 and asks before it makes anything. Run it for the person, or let them run it.

4. **Function:**

   ```bash
   (cd bindings/typescript && npm ci && npm run build) && (cd deploy/function && npm ci && npm run build)
   ```

5. **Settings:** write `deploy/aws/terraform.tfvars` or `deploy/gcp/terraform.tfvars`. Git ignores this file.

   ```hcl
   region  = "eu-west-1"
   # project = "..."             # only for Google Cloud
   image   = "public.ecr.aws/z1r5e1u1/coap-gateway:0.3.0"
   devices = ["check-only"]
   oscore  = true
   ```

6. **Plan:** in that folder. Then show what it makes and what it costs, and ask.

   ```bash
   tofu init && tofu plan -out .terraform/plan
   ```

7. **After the yes:** this makes only what the plan showed.

   ```bash
   tofu apply .terraform/plan
   ```

8. **Check:** with `aws` or `gcp`. On AWS wait 5 minutes first: a new load balancer needs that time.

   ```bash
   python3 ../community/check.py aws
   ```

9. **Remove a test:** ask first. It takes about 5 minutes on AWS. [`docs/CLOUD.md`](docs/CLOUD.md#test-it-in-your-account) says what stays.

   ```bash
   tofu destroy -auto-approve
   ```

For real devices, change `devices` to their names, and keep the state in an encrypted remote backend: it holds all keys.

## If something fails

- No answer from `coap-client`: it must be libcoap 4.3.5 or later **with OpenSSL**. On Debian and Ubuntu it can have the name
  `coap-client-openssl`: make a link with the name `coap-client`.
- `4.04`: no such path in `app.mjs`. `5.02`: the function failed, look at its log. `5.03`: it is busy, too many
  large downloads are open, or the gateway has no connection to it, and then the log of the gateway has a line. `5.04`: it
  took more than 30 seconds.
- Report a result from a real account, also a bad one, with the
  [form](https://github.com/adarrshpaul/coap-verified/issues/new?template=cloud-result.md). Ask the person first.
