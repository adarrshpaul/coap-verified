---
type: fact
id: fact-rfc-modules-20261225
title: Proxy, directory, access tokens, DNS and new keys after a restart
valid_from: 2026-12-25
layer: current
author: claude-code
---

# Proxy, directory, access tokens, DNS and new keys after a restart

- New Rust modules: `proxy` (full), `rd`, `ace`, `renew`, `dns`, `stateless`, `cbor`, `senml`, `multipart`, `problem`, `uri`.
- `docs/RFC-COVERAGE.md` gives the status of each RFC. It includes the 40 RFCs from the list of the user.
- TypeScript and Python do not have these modules.
- Programs that we did not write test them: aiocoap (`proxy`, `rd`, `ace`, `dns`) and libcoap (`renew`, `rd`, `proxy`).
- RFC 8613 Appendix B.2: a response without a Partial IV uses "the nonce from the request". libcoap keeps the bytes of the old
  Common IV. Thus our server always sends its own number, and our client accepts the old nonce.
- libcoap also asks for an Echo value after the key change (Appendix B.1.2). The client program must answer it.
- aiocoap 0.4.18 sends a request without encryption if a module for OSCORE is missing. Install `aiocoap[oscore]` and `lakers-python`.
- Not built: RFC 9594 (its Group OSCORE profile is not an RFC), DTLS 1.3, EST, CMP, EAP, SCHC.
