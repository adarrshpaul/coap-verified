---
type: fact
id: fact-gateway-dtls-deploy-20261224
layer: current
valid_from: 2026-12-24
learned_at: 2026-12-24T20:40:00+05:30
author: claude-code
status: implemented on branch claude/enterprise-gateway, not published
---
# Gateway 0.3: DTLS, device identity and cloud modules

## Decisions
- The gateway uses OpenSSL for DTLS 1.2. The maximum version is also 1.2. OpenSSL 4.1 has DTLS 1.3, and version 1.3 ignores the cipher list.
- A device authenticates with a pre-shared key or with an X.509 certificate. The device name goes to the function in `coap-identity`.
- The libraries give `request.identity` only if the app has a token. Without a token, a caller can send a false name.
- Start with one cloud. A second cloud is one more route. A private network between clouds is not necessary.
- The Google Cloud gateway binds to the address of the load balancer. If it does not, replies have the wrong source address.
- The AWS, Google Cloud and Azure modules share `common.tf`. The file is the same in the 3 folders. CI compares the copies.

## Evidence (2026-12-24, this Mac)
- `tests/interop/secure.py`: the libcoap client passes 23 checks with DTLS.
- `cargo test -p coap-gateway`: 10 tests pass. `tofu test`: 7 runs pass with mock cloud APIs.
- 400 DTLS sessions from 16 parallel clients: 400 correct answers.
- Not run: a real cloud account, the container image, and the new CI jobs.

## Not implemented
OSCORE, Observe, DTLS Connection IDs, certificate revocation, automatic scaling. The Azure module has 1 gateway instance.
