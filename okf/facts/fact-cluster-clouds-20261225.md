---
type: fact
id: fact-cluster-clouds-20261225
title: Clusters, shared OSCORE stores and cloud choice
valid_from: 2026-12-25
layer: current
author: claude-code
---

# Clusters, shared OSCORE stores and cloud choice

Branch: `claude/cluster-and-clouds`. Base: `claude/independent-evidence` (PR 5).

- Decision (user, 2026-12-25): recommend Cloudflare Workers with Durable Objects for UDP without servers. AWS and Azure get a workaround (the gateway). The community tests Azure and Google Cloud.
- `SecureApp` saves a claim with compare-and-swap before it runs the handler. A command runs one time or zero times. There is no lease.
- Do not delete, expire or restore the records of a store. Old numbers with the same keys break the encryption.
- A gateway puts its 3-byte number in each DTLS Connection ID. Other gateways send the packets to the owner. Sessions do not move to a different gateway.
- The routing key is a hint. The server must check the encryption.
- `docs/CLOUD.md` lists each problem with its status and its evidence. It also lists what is not built.
- No module ran in a real cloud account. The store tests use emulators.
- Test rule: OSCORE checks must use new keys or higher numbers for each run. A server refuses old numbers.
