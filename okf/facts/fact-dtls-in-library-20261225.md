---
type: fact
id: fact-dtls-in-library-20261225
title: DTLS 1.2 with shared keys in the Rust library
valid_from: 2026-12-25
valid_to: 2026-12-25
layer: history
author: claude-code
---

# DTLS 1.2 with shared keys in the Rust library

- The `dtls` feature uses the crate `dimpl` 0.10 for the handshake and the records. Our module keeps the sessions and the limits.
- Reason: OpenSSL cannot go into the WebAssembly of the TypeScript package. `dimpl` is Rust only, and has no sockets.
- `dimpl` repeats its cookie message by time. One datagram from a false address caused 300 bytes. Our module stops this.
- `dimpl` has no Connection IDs and no raw public keys. It has no `ECDHE_ECDSA_WITH_AES_128_CCM_8`, which RFC 7252 requires
  for certificates.
- `dimpl` reads `std::time::Instant`. This type does not work in `wasm32-unknown-unknown`. TypeScript needs a changed copy or
  a change in `dimpl`.
- `dimpl` needs Rust 1.89. The library without this feature needs Rust 1.88.
- Next: certificates, DTLS 1.3, Connection IDs, then TypeScript and Python.
