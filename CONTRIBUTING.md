# Contributing

The most useful things you can send, in this order:

1. **A packet or a sequence that breaks something.** Add the bytes to [`vectors`](vectors) or `fuzz/seeds/messages`, or
   paste them in an issue. For anything an attacker could use, see [how to report it](docs/SECURITY.md#report-a-fault).
2. **A result from a real cloud account.** [`docs/CLOUD.md`](docs/CLOUD.md) has the script. A failure helps as much as a pass.
3. **A review** of OSCORE, EDHOC, Group OSCORE or the DTLS part of the gateway, if you know these protocols.
4. Code. Open an issue first if it's more than a repair, so we can agree on the goal.

## Before you send code

```bash
scripts/check.sh
```

It takes about a minute. GitHub runs the long tests on your pull request.

- A repair comes with a test that fails without it. Say in the pull request that you saw it fail.
- Library code has no `unsafe`, `unwrap`, `expect` or `panic!`, because one packet must never stop a server. CI refuses them.
- If you must silence a lint, use `#[expect(..., reason = "...")]`.
- The core has no sockets, no clock and no dependencies without a feature. Rust 1.88 must build it.
- CI repeats the tests of the library in an emulator that is hundreds of times slower. So a test with many random runs does
  fewer there: `if cfg!(miri) { 3 } else { 300 }`.
- Merge only after the job `all checks` is green. A branch rule for `main` that requires it makes GitHub refuse anything else.
- A number in the documentation needs a command that reproduces it. If something isn't tested, write that.

You may use AI tools. You're still responsible for each line, so read it, test it and be ready to explain it.

[Adarrsh Paul](https://github.com/adarrshpaul) decides what goes in.
