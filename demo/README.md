# Demo: two doors, one attacker

Try it: [coap-verified.pages.dev](https://coap-verified.pages.dev)

Two phones control two door locks, and you attack both at the same moment. One pair uses encryption (OSCORE). The phones,
locks and network are simulated in the page. The protocol code on both ends is this library, compiled to WebAssembly.

Build one HTML file (needs Node and `wasm-pack`), then open `demo/dist/index.html`:

```bash
node demo/build.mjs
```

[`tests/claims.rs`](tests/claims.rs) checks each claim of the page: `cargo test -p coap-demo`.
