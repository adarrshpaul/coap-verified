---
type: fact
id: fact-gaps-filled-20261225
title: Missing parts that are built on claude/fill-the-gaps
valid_from: 2026-12-25
layer: current
author: claude-code
---

# Missing parts that are built on `claude/fill-the-gaps`

- The user asked to fill all gaps (2026-12-25). `docs/CLOUD.md` lists the status of each part.
- `SecureApp` accepts uploads in blocks and Observe. TypeScript and Python use the same record format, so one store can serve both.
- A block with a lower OSCORE number than the start of its upload is refused. Without this rule, an attacker can move an old block into a new upload.
- A gateway that stops sends each DTLS session with a Connection ID to the newest other gateway. The session is encrypted with a key from `COAP_CLUSTER_KEY`. OpenSSL cannot import a session, so `gateway/src/handover.rs` has its own record layer.
- Push over WebSockets works on Workers and with events of Azure Web PubSub.
- AWS API Gateway closes a WebSocket that sends binary frames. CoAP over WebSockets is not possible there.
- `Telemetry` sends batches. Lambda gives one request to one instance, so there is nothing to join there.
- Derived keys are erased from the heap. `tests/key_wipe.rs` checks it. Copies on the stack are not erased.
- `release-packages.yml` can publish to crates.io, npm and PyPI. The user must do the setup in `docs/RELEASE.md` first. Nothing is published.

## Still open

- No run in a real cloud account. No review by an independent expert.
- Not built: forwarding proxy, TCP connections, DTLS 1.3, key distribution for groups, resource directory, Observe through the gateway.
