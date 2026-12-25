---
type: fact
id: fact-coap-over-tcp-20261225
title: CoAP over TCP for clients and servers
valid_from: 2026-12-25
layer: current
author: claude-code
---

# CoAP over TCP for clients and servers

- `src/connection.rs` is RFC 8323 for both sides of a connection. It has no socket and no clock. It needs `alloc`.
- `examples/tcp.rs` is a server and a client with the standard library.
- `tests/interop/tcp.py` makes 16 checks with aiocoap 0.4.18 and libcoap, each as client and as server.
- The fuzz target `connection` found one fault before release: `cancel` wrote the full payload of a large request.
- aiocoap 0.4.18 ignores a notification without a larger Observe number. Thus we send a number, but the RFC permits an empty value.
- The aiocoap 0.4.18 server sends an observed resource in one message. It ignores our Max-Message-Size. Then our side ends the connection.
- The application must set the time limits. A silent peer gets no answer from the library.
- Not tested: a TLS stream. Not built: TCP in the gateway, a WebSocket client in Rust.
