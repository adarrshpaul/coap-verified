---
type: fact
id: fact-rfc-coverage-demo-20261224
layer: current
valid_from: 2026-12-24
learned_at: 2026-12-24T23:30:00+05:30
author: claude-code
status: implemented on branch claude/rfc-coverage-and-demo, not published
---
# Observe, client, OSCORE and the lock demo

## Decisions
- `docs/RFC-COVERAGE.md` is the one list of RFC status. Change it when the code changes.
- Observe is off by default (`Config::max_observers` is 0). If it is on and the program does not call `notify`, clients wait for changes that never come.
- OSCORE runs above the endpoint. The endpoint removes duplicates before `Context::open`. If it did not, a retransmission would look like a replay.
- The first response uses the nonce of the request. Each later response uses its own nonce. `Binding` has no `Clone`, so that a nonce is not used twice.
- The inner block size is 512 bytes. An encrypted block of 1024 bytes does not fit in one outer block.
- OSCORE uses `aes` 0.8, `ccm` 0.5, `hkdf` 0.12 and `sha2` 0.10. They support Rust 1.82. Since 2026-12-25 the minimum is 1.85, see `fact-quality-review-20261225`.
- The demo is a door lock. The visitor is the network. Both ends run the real library in WebAssembly.

## Evidence (2026-12-24, this Mac)
- The output is the same as test vectors 4 to 8 of RFC 8613 Appendix C.
- `tests/interop/oscore.py`: 15 checks pass with aiocoap and libcoap. `run.py` (7 server setups) and `secure.py` also pass.
- The design audit of the demo page: 0 FAIL, 0 WARN at 1440 px and 390 px.
- Not run: the changed CI file. No independent expert has reviewed the OSCORE code.

## Not implemented
OSCORE and a client in TypeScript and Python. Observe and Echo in the gateway. EDHOC, multicast, TCP connections, Resource Directory, ACE, EST.
