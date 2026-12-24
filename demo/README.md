# Demo: try to break this lock

A phone controls a door lock, and you are the network between them. The phone, the lock and the network are
simulated in the page. The protocol code on both ends is this library, compiled to WebAssembly.

Build one HTML file (needs Node and `wasm-pack`), then open `demo/dist/index.html`:

```bash
node demo/build.mjs
```

[`tests/claims.rs`](tests/claims.rs) checks each claim of the page: `cargo test -p coap-demo`.
