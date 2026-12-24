---
id: fact-security-evidence-20261224
author: claude-code
as_of: 2026-12-24
layer: current
status: implemented on branch claude/independent-evidence, in a pull request, not published
---
# Evidence and security of the core

- `docs/EVIDENCE.md` lists checks that do not depend on the author: libcoap comparison by fuzzing, Kani proofs, aiocoap
  under 15% loss, heap floods, mutation testing.
- `docs/SECURITY.md` lists ten attack areas. Each row names a test. Each area names what is still open.
- `main` at `2a31715` fails CI. PR 4 was merged before the CI repair. This branch has the repair.
- Breaking change: `Endpoint::new` needs a random `u128`. `Config::echo_secret` is gone. `Config::verify_addresses` is on.
- Breaking change: `oscore::Context::restore` needs a random echo value. After it, call `reserve` before you send.
- Breaking change: `serveUdp` and `serve_udp` need `insecure` for an address that is not loopback.
- Discovery: aiocoap 0.4 clients do not answer an Echo challenge on plain UDP. Thus an address without proof gets small
  blocks and no observation, not an error.
- Decision: do not claim "secure" or "verified by experts". No independent person has reviewed the code.
