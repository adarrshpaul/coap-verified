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
