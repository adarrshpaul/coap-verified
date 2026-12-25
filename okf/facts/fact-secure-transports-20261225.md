---
type: fact
id: fact-secure-transports-20261225
title: TLS, OSCORE algorithms, and DTLS with certificates in three languages
valid_from: 2026-12-25
layer: current
author: claude-code
supersedes: fact-dtls-in-library-20261225
---

# TLS, OSCORE algorithms, and DTLS with certificates in three languages

- Branch: `claude/secure-transports`. The next version is 0.3.0, because npm has 0.2.0 and a version cannot be replaced.
- `dtls/` is a changed copy of dimpl 0.10.0 (crate `coap-verified-dtls`). `dtls/PATCHES.md` lists each change. Publish this crate
  before `coap-verified`.
- `src/dtls.rs`: ECDSA certificates with DTLS 1.2 and 1.3, shared keys with DTLS 1.2, Connection IDs with both.
- Missing: shared keys with DTLS 1.3, raw public keys, RSA, SNI, certificate revocation lists.
- Connection IDs with DTLS 1.3 are tested only between our client and our server. OpenSSL 4.1 and libcoap do not have them.
- TypeScript: `serveDtls` in `coap-verified/dtls`, and `connect('coaps://…', { dtls })`. DTLS is a separate WebAssembly file
  of 1.4 MB. It loads only when a program uses it. Workers do not get it.
- Python: `App.serve_dtls`, and `connect("coaps://…", dtls=…)`.
- `bindings/shared/src/dtls.rs` has the logic for both packages.
- dimpl failed in the first second of a Node process: its clock had no earlier time. The copy repairs this.
- OSCORE has seven algorithms (feature `algorithms`) and `Proxy-Uri`. The option `algorithm` exists in all three languages.
- `examples/tls` is CoAP over TLS with rustls.
- Interop on this Mac: `dtls.py` 12 checks and `dtls_certificates.py` 20 to 22 checks for each language.
- Not run on this Mac: `cid_library.py` (needs Mbed TLS). CI runs it.
