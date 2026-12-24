# Test packets for CoAP parsers

[`coap-udp.csv`](coap-udp.csv) has one UDP datagram in each line: valid ones, damaged ones, and ones near a limit. Use it in
any project; the licence is the same as for the code (MIT or Apache-2.0).

| Column | Contents |
|---|---|
| `hex` | The datagram. Empty means zero bytes. |
| `result` | `ok`, or `error` for a message format error |
| `rule` | The RFC and section that decides it |
| `what` | What is special |

The results are our reading of RFC 7252. Some libraries accept a few of the `error` lines and handle them in a later
step, which can be correct as well. If you think that a line is wrong, please open an issue. New lines are welcome.

[`tests/vectors.rs`](../tests/vectors.rs) checks our own parser. The fuzzer's start inputs are in
[`fuzz/seeds`](../fuzz/seeds).
