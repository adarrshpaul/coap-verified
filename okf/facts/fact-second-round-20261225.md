---
id: fact-second-round-20261225
author: claude-code
as_of: 2026-12-25
layer: current
status: implemented on branch claude/independent-evidence, in a pull request, not published
---
# Second search for faults, with many-step tests

- `docs/EVIDENCE.md`, section "Second round", lists each fault and how we found it.
- `tests/model.rs`: a simple server is the reference for `Endpoint`. Change both files when you change a rule. Variables:
  `MODEL_SEED`, `MODEL_RUNS`.
- `tests/scenarios.rs`: random limits, loss, restarts and new addresses. Variables: `SCENARIO_SEED`, `SCENARIO_RUNS`.
- `tests/fixed.rs` compares the bytes of the two servers. Four differences are permitted. The test names them.
- `src/*_audit.rs` hold tests of private parts.
- Fair rule: a peer that holds a quarter of the table loses its own oldest request first.
- `coap-lite` 0.13.3 reads large option numbers in the wrong byte order on big-endian processors. We did not report it.
  A report needs the approval of the user.
- Protocol limits, not repairable in the library: a command can run two times after a server crash. Without OSCORE, it can
  also run two times after an address change.
- Decision: call these faults "faults in our own code". Do not call them zero-days in marketing text.
- User rule (2026-12-25): run the long tests on GitHub, not on this Mac. The repository is public, so the minutes are free.
  Local: `scripts/check.sh` (44 seconds, 0.8 GB), then `scripts/check.sh clean`.
- `cargo-mutants` leaves copies of the project in `$TMPDIR` when you stop it. They used 13 GB. `check.sh clean` deletes them.
- Workflows: `ci.yml` (pull request), `nightly.yml` (fuzzers with a saved corpus, new seeds), `mutation.yml` (Sunday).
- GitHub stops scheduled workflows after 60 days without a commit.
