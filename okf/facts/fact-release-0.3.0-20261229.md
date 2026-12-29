---
type: fact
id: fact-release-0.3.0-20261229
title: How 0.3.0 is published, and what was missing for it
valid_from: 2026-12-29
layer: current
author: claude-code
---

# How 0.3.0 is published, and what was missing for it

The steps are in `docs/RELEASE.md`. The user asked for this order: image on AWS, then npm, then PyPI. crates.io was not asked for.

- The practice run of `release-packages.yml` on `main` (d2ca6ae, run 52461209318) passed and published nothing.
- No check started the Arm image before, and the AWS module needs that one. Now `release-image.yml` tests both images with
  `tests/interop/secure.py` (`GATEWAY_IMAGE=coap-gateway OURS=python`) before it pushes them.
- The packages and the image had no licence texts of the other projects in them. `scripts/licences.py` makes
  `LICENSE-THIRD-PARTY.txt`. It stops if a crate has no licence text. npm 0.2.0 does not have this file.
- GitHub gives this repository the new form of identity: `repo:adarrshpaul@24841085/coap-verified@1426305297:...`. An AWS trust
  rule with only the names does not match.
- crates.io trusts a workflow only for a crate that exists. Until a person publishes the first version, the workflow leaves it out
  and shows a warning.
- GitHub makes an environment that does not exist without a reviewer. Make `release` before the first tag `v*`.
- `coap-client` before libcoap 4.3.5 reads no key in hex. It takes the text `0x0011...` as the key, sends a wrong key and prints
  nothing. Ubuntu 24.04 has 4.3.4, so the first run of the image test failed on the Arm machine. The image was correct. The
  test now uses keys of letters. The deploy guide, `try.sh` and `check.py` name the version.
- The image has OpenSSL 4.1.0 from the crate `openssl-src`. The other checks on GitHub use the OpenSSL of Ubuntu.
- **Published on 2026-12-29 from d12ee88:** the image `public.ecr.aws/z1r5e1u1/coap-gateway:0.3.0` (also on `ghcr.io/adarrshpaul`),
  npm `coap-verified` 0.3.0 and PyPI `coap-verified` 0.3.0. The tags are `gateway-v0.3.0` and `v0.3.0`.
- The public files have the same hashes as the files from the release run. Both packages were installed on a Mac from the
  registries. Each talked to a server of the other, with UDP and with DTLS. The image has not run on AWS itself yet.
- The first upload of the Intel image was refused ("denied") while the Arm job made the same new entry on GitHub's registry. The
  second try passed. This can only occur for a new image name.
- GitHub had no free macOS machine for 15 minutes, two times. The run then stops. `gh run rerun <id> --failed` repairs it.
- The DTLS test `dtls13_old_epoch_record_accepted_after_key_update` failed in about 1 of 20 runs. The test was wrong, not the
  library: with the low limit of the test, a fifth receive key could push out the first one. Of 600 runs, all 32 failures had
  receive key 7 and all 568 passes had 6. Repaired: 1,200 of 1,200 runs pass.
- AWS user `adarrsh-mac` is in the group `developer` with `PowerUserAccess`. It cannot make roles. The root user made the stack.
- crates.io has `coap-verified` and `coap-verified-dtls` 0.3.0 since 2026-12-29 12:11 UTC. The user published them by hand from
  c0d890d (the files of PR 51). They need two crates, because crates.io takes no dependency by path. An empty project with
  `cargo add coap-verified` built the examples, and client and server talked to each other. The README on crates.io still says
  "not on crates.io yet" until the next version.
- Open: a trusted publisher for both crates. Without it, the crates.io step of the next release fails.
- README section "Use it in the cloud" (2026-12-29): the code of the section ran with the published 0.3.0 packages, 11 of 11 combinations
  of language and platform, with a libcoap device through the gateway on one computer. The upload commands and `docker run` were not run.
- Found with it: functions-framework for Python refuses `app.cloud_function` ("needs to be of type function. Got: method"). A plain
  function that calls it works. The unit test did not see this, because it does not use the framework.
- `deploy/aws/setup.sh` (2026-12-29): one script for plan, apply, check and destroy, with the public image and the published npm
  package. Run against the real account up to the plan (36 resources, ap-south-1, nothing made). The function that it built worked
  behind the gateway on one computer. NOT run: apply, check, destroy. The module default for `image` is now the public image.
- The everyday login on the Mac (PowerUserAccess) cannot create IAM roles. The script stops before it makes anything.
- README "Try it in one minute" (2026-12-29): server and client in TypeScript and Python, no Rust or other CoAP program. Run with the
  published 0.3.0 packages. `tests/readme.py` runs this code and the cloud functions in CI with the local packages.
- `deploy/local/try.sh` uses the published npm package now (no wasm-pack). The gateway still needs Rust: no gateway binary is
  published. Ran here: `/me` answered `sensor-1`.
- Open: a real `setup.sh` apply, check and destroy. It needs an AWS login that can create IAM roles, and a yes for the cost.
