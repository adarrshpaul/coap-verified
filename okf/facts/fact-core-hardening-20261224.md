---
type: fact
id: fact-core-hardening-20261224
layer: current
valid_from: 2026-12-24
learned_at: 2026-12-24T19:42:00+05:30
author: claude-code
supersedes: [fact-coap-verified-001, fact-sansio-ffi-coap-001]
status: merged to main (PR 2), not published. DTLS came later, see fact-gateway-dtls-deploy-20261224
---
# Core 0.2, gateway, TypeScript and Python packages

## Faults in 0.1.0 (each has a test in `tests/parser_regressions.rs`)
- The parser took the first 0xFF byte as the payload marker. It refused valid messages with 0xFF in an option.
- A 7-byte message caused an integer overflow: a panic in a debug build, a wrong option number in a release build.
- The parser accepted an empty message (code 0.00) with a token or a payload.
- The fuzz test had no options, so it did not find these faults.
- Tests with the names TD_COAP_CORE_03 and 14 did not agree with the ETSI list. No test ran a server.

## Decisions
- Lambda, Cloud Run, Azure Functions and Workers do not accept UDP. `coap-gateway` keeps the UDP state.
  It sends one CoAP message in an HTTPS POST body to the function.
- The protocol rules are only in Rust. The TypeScript package uses WebAssembly. The Python package uses PyO3.
- The server refuses If-Match, If-None-Match and other critical options until the application lists them.
- Stateless mode refuses Block1 uploads. The gateway and the UDP servers join them.
- Not implemented: Observe, client API, DTLS, OSCORE, Echo, multicast.

## Evidence (2026-12-24, this Mac)
- `cargo test`: 61 tests pass. TypeScript: 12 pass. Python: 11 pass.
- `tests/interop/run.py`: the aiocoap client passes against 7 server setups, with the local Workers runtime.
- 20 deliberate code faults: the tests found all 20.
- Not run: `scripts/check_tshark.sh`, the Dockerfile, the new CI file, and any real cloud account.

## Existing solutions (do not rebuild)
coap-lite, coap-rs, coap-message (Rust), aiocoap (Python), node-coap, libcoap. The different part here is one handler
for UDP and serverless platforms.
