---
type: fact
id: fact-quality-review-20261225
title: Third review, quality rules and project files
valid_from: 2026-12-25
layer: current
author: claude-code
---

# Third review, quality rules and project files

- Decision (user, 2026-12-25): the public pages must say that Adarrsh Paul started and directs the project. They also say that Claude wrote much of the code.
- Six faults are repaired. `docs/EVIDENCE.md` lists them under "Third round".
- `p256` is 0.14 because of RUSTSEC-2026-0387. The minimum Rust version is 1.88. This replaces the 1.82 note in `fact-rfc-coverage-demo-20261224`.
- A gateway accepts cluster frames only from the addresses in `COAP_CLUSTER_PEERS`. The AWS module permits 4 gateways.

## Recommendations that we tested

| Recommendation | Result |
|---|---|
| `cargo deny` | Used in CI. It found RUSTSEC-2026-0387 |
| Lints against panics | The core had them. The gateway has them now |
| `#[expect]` with a reason | Used. It found one old exception that was not necessary |
| Actions with a fixed commit, Dependabot | Used |
| Each feature alone, documentation without warnings | Used in CI |
| Lints for sums, indexes and casts | Not used. About 300 places in each crate. We read the list for the core and gateway and found no crash from the network |
| `missing_docs` | Not used. 171 places, most are names such as `NOT_FOUND` |
| `cargo vet` | Not used. Nobody here does the audits, so the result would say nothing |
| `cargo semver-checks` | Not used. There is no published version to compare with |
| `rust-toolchain.toml` | Not used. It would replace the versions that the CI jobs select |
| `typos` | Not used. It reported only names such as COSE |
| `zeroize` | Part. The AES and P-256 crates erase their keys. Our copies of derived keys stay in memory |
| Comparison table with other libraries, cost table | Not used. The user rule forbids the first. Nobody measured the second |
