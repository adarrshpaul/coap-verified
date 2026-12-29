---
type: fact
id: fact-pr48-review-20261229
title: Review of PR 48, with a test for each fault
valid_from: 2026-12-29
layer: current
author: claude-code
---

# Review of PR 48, with a test for each fault

The user asked for proof of each finding before a repair. Rule: a finding is real only if a new test fails on the unchanged
code of PR 48 (commit 0e4073e). The repairs are in `main` since 2026-12-29 (PR 49, merge commit d2ca6ae).
All five faults are in code that PR 48 adds (395174c). They were in `main` for 8 hours. No release has them.
All 17 checks of PR 49 passed on 4781fb5, and `main` has the same files. The logs show that each of the 10 new tests ran.
No second person reviewed PR 49.

| Finding | Proof on the unchanged code | Repair |
|---|---|---|
| Proxy: dropped lookups count for ever | The test failed. 400 s later, a new client still got 4.01 | `src/proxy.rs`: forget requests that the endpoint forgot |
| Address proofs: one computer ends those of others | The test failed: 0 of 19 devices kept their proof. The harm is smaller than the review said: a device needs a few more datagrams, and nothing breaks | `src/endpoint.rs`: `Proofs`. The owner with the most proofs loses its oldest one |
| Library DTLS: a false cookie costs more than none | Measured: 36.8 µs, not 7.9 (shared keys), and 225 µs, not 104 (certificate) | `src/dtls.rs`: check the cookie first |
| Gateway: a download that stopped keeps its memory | Shown with the real program and a short limit. The harm is small: at most 64 MB, and the device got a complete old file | `gateway/src/target.rs`: `Targets::tick` each second |
| Gateway: two plain clients behind one address share a download | Shown with the real program: 1,024 bytes of version 1 and 38,976 of version 2 in one file | The key has the address and port. The limits are for the network |
| Gateway: no rate limit for hellos without a cookie | No change is necessary. The smallest hello with an answer has 61 bytes, and the answer has 60. A shared limit would stop real devices | none |

- Found while measuring: a DTLS server with a certificate loaded its private key for each false hello. This was also in `main`.
  `dtls/src/crypto/late_key.rs` loads it after the cookie. 104 µs before, 12 µs after (Apple M5).
- The keys of downloads held all options of a request, up to 64 KB, and did not count as memory: 4,000 downloads of one small file
  used 260 MB. Now the key has a hash of 32 bytes.
- The repair of the address proofs costs memory: 475 bytes for each client with a proof, not 156. The maximum in `memory_limits`
  is 28.5 MiB, not 26.4.
- DTLS 1.3 does not have the false cookie fault: such a hello costs the same as one without a cookie.
- Open: an attacker with more IPv6 networks than places in the table can still end address proofs. SECURITY.md says so.
- A new test can fail, or pass, for a wrong reason. Two of the first tests did. Break the new code on purpose, one line at a
  time, and look if a test notices. This showed two cases without a test: the client in the key of a
  download, and the new cookie for a device whose cookie is too old.
