# The same packets, read by five CoAP libraries

A gateway and a device often use different CoAP libraries. If they read one packet differently, a filter in front can
miss what the device behind it does. So we give the same packets to several parsers and compare the answers.

## Result

Measured on 2026-12-25 with 25 packets where the RFC text leaves one answer, and 100,000 random changes of them.

| Library | Agrees with the RFC text, of 25 | Random packets read differently from coap-verified, of 100,000 |
|---|---|---|
| coap-verified, this commit | 25 | |
| libcoap 4.3.5b (`851533c`) | 23 | 2,181 |
| coap-lite 0.13.3 | 19 | 6,734 |
| aiocoap 0.4.18 | 19 | 12,173 |

go-coap 3.10.0 is the fifth. It runs only on GitHub: the summary of the job "five CoAP parsers, the same packets" has the
current table with all five.

## Read this before you quote it

- **We chose the 25 packets, and our parser was built against them.** 25 of 25 is the least we can expect from it.
- **A different answer is not a security fault.** Most differences are a library that accepts a damaged packet, which can be
  a decision: be liberal in what you accept. Nobody reported a harm from these.
- **For the random packets, nobody decides who is right.** The number shows only how often two libraries disagree.
- This compares parsers. It says nothing about speed, features or age. The others support things that we do not
  have. libcoap, for example, has DTLS inside the library, and many people use it in production.

## The differences

| Packet | RFC 7252 | Read differently by |
|---|---|---|
| Version 0 or 2 | 3: ignore it | coap-lite accepts |
| A payload marker without a payload | 3: format error | coap-lite and aiocoap accept |
| An empty message with a token, an option or a payload | 4.1: format error | coap-lite and aiocoap accept |
| The token is cut off | 3: format error | aiocoap accepts |
| Token length 15 | 3: format error, also in RFC 8974 | aiocoap accepts |
| Option number 65535 | 3.1: allowed | libcoap refuses |
| Option number 65536 | 3.1: too large | libcoap reads it as option 0 |

## Repeat it

```bash
pip install aiocoap==0.4.18
tests/libraries/build.sh
```

You also need Go, cmake and a C compiler. The packets are in [`vectors/coap-udp.csv`](../vectors/coap-udp.csv), the readers in
[`tests/libraries`](../tests/libraries). If we use your library wrongly, please open an issue.

## Not compared

Memory during an attack, behaviour after a power loss, and program size. Those tests exist only for our own library
([evidence](EVIDENCE.md)). [Three servers under the same load](SERVERS.md) compares speed and memory.
