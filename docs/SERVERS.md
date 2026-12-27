# Three CoAP servers under the same load

How fast is a small server with each library, and what does it cost? The same clients send the same bytes to each one.
Before a measurement, the script checks that all servers give the same answer, byte for byte.

## Result

Measured on 2026-12-27 at commit `cb96523`, on an Apple computer (Darwin arm64, 10 processors), with 5 rounds. Each number
is the median, then the smallest and the largest. A name with a comma is the same library with one setting changed: "go-coap, one
core" is go-coap on one processor. All other rows have the default settings.

| Server | Requests per second, 64 clients | Processor time for one request, µs | Median answer time, one client, µs | 99% below, µs | Memory after 256,000 requests, MiB | Memory after 4,000 clients, MiB | Lost or wrong |
|---|---|---|---|---|---|---|---|
| coap-verified | 146,558 (142,740–153,381) | 6.7 (6.5–7.0) | 16.0 (16.0–16.0) | 24.0 (23.0–50.0) | 6.1 (6.1–6.1) | 5.2 (5.2–5.3) | 0 |
| libcoap 4.3.5b | 178,482 (176,547–178,846) | 5.6 (5.6–5.6) | 14.0 (14.0–17.0) | 22.0 (21.0–34.0) | 1.7 (1.7–1.7) | 4.7 (4.7–4.7) | 0 |
| go-coap 3.10.0, one core | 69,024 (68,692–69,048) | 14.5 (14.5–14.5) | 23.0 (22.0–23.0) | 44.0 (44.0–45.0) | 56.8 (56.4–57.3) | 94.2 (93.7–98.3) | 0 |
| go-coap 3.10.0 | 106,494 (105,254–107,410) | 38.4 (37.7–38.5) | 28.0 (27.0–28.0) | 36.0 (36.0–37.0) | 54.2 (53.7–54.8) | 89.5 (88.2–99.2) | 0 |
| no CoAP, one fixed answer | 238,529 (235,631–240,978) | 4.1 (4.1–4.1) | 12.0 (12.0–16.0) | 19.0 (19.0–28.0) | 1.4 (1.4–1.4) | 1.4 (1.4–1.4) | 0 |

Does a repeated POST run again? RFC 7252 section 4.5 says that it should not. The other requests here are GETs. We
measured coap-verified again on 2026-12-28, after a repair: before, the POST ran again after 20,000 GETs. The speed did not change.

| Server | at once | after 100 other requests | after 20,000 other requests |
|---|---|---|---|
| coap-verified | no, same answer | no, same answer | no, same answer |
| libcoap 4.3.5b | **runs again** | **runs again** | **runs again** |
| go-coap 3.10.0 | no, same answer | no, same answer | no, but no answer |

## With more clients

Measured on 2026-12-27 on the same computer, 3 rounds, with [`scale.py`](../tests/servers/scale.py). Processor time for one
request in µs: the median, then the smallest and the largest.

| Server | 64 clients | 1,000 clients | 4,000 clients | 10,000 clients | 20,000 clients |
|---|---|---|---|---|---|
| coap-verified | 7.0 (7.0–7.1) | 7.4 (7.2–7.4) | 7.7 (7.5–7.8) | 11.0 (9.4–11.2) | 14.9 (14.7–15.7) |
| libcoap 4.3.5b | 5.9 (5.8–6.3) | 16.2 (16.2–16.4) | 41.3 (41.0–41.5) | 87.9 (87.7–88.2) | 246.2 (238.1–254.3) |
| libcoap 4.3.5b, 100 idle sessions | 5.9 (5.8–6.0) | 7.1 (7.0–7.3) | 7.3 (7.3–7.4) | 10.4 (10.2–10.5) | 15.4 (15.2–15.5) |
| no CoAP, one fixed answer | 4.3 (4.3–4.4) | 5.0 (5.0–5.0) | 5.5 (5.2–5.5) | 9.0 (8.5–9.0) | 11.3 (11.2–11.5) |

- **With its default settings, libcoap gets slower with each client.** It keeps a session for each one for 5 minutes, and looks
  at all of them again and again. At 20,000 clients we answered 7 times as many requests.
- **One line changes that:** `coap_context_set_max_idle_sessions(context, 100)`. Then libcoap is as fast as we are, or faster.
- The last two columns are slower for each server, also without CoAP: that is the operating system.
- In one of the 60 runs, 64 requests to libcoap were lost at the same moment. We did not look for the cause.
- Only on a Mac. On Linux, libcoap waits for packets in a different way, so the numbers can be very different.

## What it means

- **With few clients, libcoap is the fastest and needs the least memory.** It also does less: it does not remember requests, so your program
  must do that for commands that must not run two times.
- **coap-verified** is slower than libcoap and faster than go-coap. It remembers each request for about 4 minutes, so that a
  repeated command does not run again. This list has a limit, `max_exchanges` in `endpoint::Config`: 10,000 requests. If it is
  full, the oldest ones go, reads (GET, FETCH) before commands. So a repeated command can run again only after 10,000 other
  **commands** in 4 minutes, or 5,000 if the clients did not prove their address (Echo or DTLS). Refused requests and blocks of
  uploads count as commands here. If your server gets more, set a higher limit. It costs memory: with 1,000,000, the server used 210
  MiB after 256,000 requests, and not 6 MiB. The speed was about the same.
- **go-coap** uses several processors. More requests per second then cost more processor time for each one. The row "one
  core" has `GOMAXPROCS=1`. When it has no space for an answer, it still knows the request and does not run it again.
- **Most of the time is not CoAP.** A program that knows only one answer needs 4.1 µs for each request. That is the
  operating system.

## Read this before you quote it

- **We wrote all servers, and we know our library best.** If we use yours wrongly, please open an issue.
- One computer, without a real network. The clients run on the same computer and need processors too. Linux gives other numbers.
- Each server has the default settings of its library, except where the name says something else. The defaults are
  different: go-coap takes 4,096 clients at the same time, so we use 4,000.
- One small GET without encryption. This says nothing about DTLS, OSCORE, Observe or large bodies.
- The processor time has the start of the program in it.

## Repeat it

```bash
tests/servers/build.sh 5
```

You also need Go, cmake and a C compiler. It takes about a minute and a half. Then `tests/servers/scale.py` measures more clients. Close other programs first. It does not run in CI,
because the speed of a shared computer changes too much. The programs are in [`tests/servers`](../tests/servers) and
[`examples/compare_server.rs`](../examples/compare_server.rs).
