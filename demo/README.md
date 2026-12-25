# Website

[coap-verified.pages.dev](https://coap-verified.pages.dev): a repeatable attack, a packet reader, and the evidence for each
claim. The simulation and the packet reader are this library, compiled to WebAssembly.

| Where | What |
|---|---|
| [`src/sim.rs`](src/sim.rs) | The attack on two simulated locks. One seed gives one run |
| [`src/inspect.rs`](src/inspect.rs) | The packet reader |
| [`data`](data) | The failure matrix, the RFC clauses, the measurements and one saved run |
| [`site`](site) | Pages, style and browser script |
| [`DESIGN.md`](DESIGN.md) | Colors, sizes and what we leave out |

Build and test it (needs Node, `wasm-pack`, and Chrome for the last line):

```bash
node demo/data/check.mjs
node demo/build.mjs
cargo test -p coap-demo
python3 demo/tests/page.py
```

`check.mjs` fails if a page names a test that doesn't exist. With `--network` it also looks up the tests of the other
projects on GitHub, at the commit that we read. If you found a mistake in the matrix, change
[`data/matrix.mjs`](data/matrix.mjs) and open a pull request.

The build also makes `dist/card.png`, the picture for link previews, from the commit and the counts in `data`.
CI keeps each build for five days as the `website` artifact of its run.
