---
type: fact
id: fact-language-modules-20261225
title: The new Rust modules in the TypeScript and Python packages
valid_from: 2026-12-25
layer: current
author: claude-code
---

# The new Rust modules in the TypeScript and Python packages

- `bindings/shared` is one Rust crate for both packages. It has `call(name, args)` for functions and `Handle` for objects.
  Each language has only a value translator (`values.rs`) and thin modules.
- New in both packages: client, `RenewApp`, `TokenApp`, `ResourceDirectory`, proxy, DNS over CoAP, SenML, multipart, problem
  details, CBOR, stateless tokens.
- The state of `RenewApp`, `TokenApp`, `ResourceDirectory` and the proxy is in the memory of one process. Do not use them in
  cloud functions. Use `SecureApp` there.
- The simple registration of the directory is off by default. A false sender address could register a device.
- An encrypted observation needs a second request if the server does not know the address. The second request must be a new
  one, because a copy is a replay. The clients do this.
- Tests with aiocoap and libcoap: `OURS=typescript python tests/interop/rd.py`. See `tests/interop/programs.py`.
- TCP, Q-Block, EDHOC and groups are only in Rust.
