---
id: fact-evidence-website-20261225
type: fact
layer: current
valid_from: 2026-12-25
author: claude-code
source: branch claude/secure-transports, pull request 34
---

# The website shows evidence, not a game

The user said that the old demo with two doors looks childish. The new website replaces it.

- `demo/data` holds the facts. `demo/build.mjs` makes five pages from them, from `docs` and from a run of the library.
- `demo/data/check.mjs` fails if a page names a test that does not exist. With `--network`, it also checks the tests of the other projects at fixed commits.
- The build fails if no commit adds a test that the page names. Commit a new test before you build. CI needs the full git history.
- `demo/data/trace-7.json` is the saved run. `demo/tests/claims.rs` compares it with a new run.
- The failure matrix has five marks: proved, CI test, test, none found, out of scope. "None found" does not mean that the code is wrong.
- The measurements are from one Apple M5 on 2026-12-25. Measure again after a change to the server.
- The website is live on coap-verified.pages.dev since 2026-12-26 (commit cb96523 of main). Deploy again only when the user asks.
- CI cannot make a preview on Cloudflare: that needs an API token in the GitHub secrets. CI keeps the built website as an artifact for five days.
