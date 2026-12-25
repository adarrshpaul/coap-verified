---
type: fact
id: fact-library-comparison-20261225
title: Fault regression suite, library comparison, RFC 6690 and 8075, new demo
valid_from: 2026-12-25
layer: current
author: claude-code
---

# Fault regression suite, library comparison, RFC 6690 and 8075, new demo

- `tests/cve_class_regressions` has 28 packet files. It passes in debug and release builds.
- `tests/libraries/build.sh` compares 5 parsers. `docs/LIBRARIES.md` has the result and its limits. We found no fault in our parser with it.
- `go-coap` runs only in CI, because this Mac has no Go. This Mac also has no `cmake`.
- `src/link.rs` is RFC 6690. `src/http.rs` is the RFC 8075 tables. There is no HTTP proxy.
- The demo shows 2 doors with the same attack. `demo/tests/page.py` plays each attack in Chrome.
- In the demo, a question and its answer must take less than 2 seconds. If not, the phone sends the question again.
- Do not write that one handler runs on a microcontroller and in a cloud function. The two servers use different handler types.
- Not built: a comparison of memory, power loss and program size between libraries.
