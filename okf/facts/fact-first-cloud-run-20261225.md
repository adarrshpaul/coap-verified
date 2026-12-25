---
type: fact
id: fact-first-cloud-run-20261225
title: First run in a real cloud account, on Cloudflare
valid_from: 2026-12-25
layer: current
author: claude-code
---

# First run in a real cloud account, on Cloudflare

- Demo: Pages project `coap-verified`, address `https://coap-verified.pages.dev`. Build with `node demo/build.mjs`. Deploy with
  `npx wrangler pages deploy demo/dist --project-name=coap-verified --branch=main --commit-dirty=true`.
- Worker: `coap-verified-devices` from `examples/typescript/wrangler.devices.toml`. It has one Durable Object for each device.
- UDP to a local `coap-gateway` and HTTPS to the Worker: 6 of 6 checks passed. WebSocket push: 8 of 8 checks passed.
- Direct UDP was not tested. It needs a zone on a Pro plan or higher and the paid Spectrum add-on. The Pro plan costs 20 USD
  each month with annual payment. The Spectrum documentation gives no price.
- The run found one fault in the guide: the device name `check-push` has 10 bytes, and the limit is 7 bytes.
- The Keychain entry `CLOUDFLARE_API_TOKEN` was refused by the Cloudflare API on this date. The Wrangler sign-in works.
- `docs/COMPARISON.md` compares seven projects. Update it when a library makes a release.
