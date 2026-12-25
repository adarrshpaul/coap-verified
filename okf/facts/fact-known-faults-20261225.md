---
type: fact
id: fact-known-faults-20261225
title: Published CoAP faults and dependency updates
valid_from: 2026-12-25
layer: current
author: claude-code
---

# Published CoAP faults and dependency updates

- `docs/KNOWN-FAULTS.md` lists 8 published faults. Each source was read on 2026-12-25. Four of the 8 worked against earlier versions of our code.
- Do not cite CVE-2024-31031 for option numbers. It is about `coap_update_token`, and the maintainer calls it a false positive.
- The CVE-2026-29013 record links commit b7847c4. That commit does not change `oscore_cbor.c`. The released 4.3.5b source has the check.
- CVE-2024-46304 is a null pointer read, not a buffer overflow.
- `aes`, `ccm`, `hkdf` and `sha2` share types. Update them together. `aes` 0.9.3 and later need Rust 1.89.
- Do not restart an old CI run of a pull request that has a newer commit. The restart cancels the newer run.
