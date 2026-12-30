# Evidence

Do not trust this library because its tests pass. The author of the code also wrote most of the tests, and an
AI assistant wrote much of both (the commits name it). A test that repeats the author's misunderstanding
passes. So this page lists evidence that does not depend on the author, the command to get it again, and what is
still open.

## Independent judges

| Judge | Question | Result | Run it |
|---|---|---|---|
| libcoap 4.3.5b, the C reference | Do both parsers read the same bytes in the same way? | 10 million inputs, half of them without debug assertions: no unexplained difference | `scripts/fuzz.sh` |
| Kani, a model checker | Can any input break a rule? | 7 proofs hold | `cargo kani --features oscore` |
| aiocoap clients | Is the server correct if the network loses 15% of the packets? | No wrong answer and no request that ran two times. In the last two runs of 180 exchanges, 359 were correct and 1 ended with a timeout | `python tests/interop/chaos.py` |
| Eclipse Californium, the Java reference | Does our server pass the ETSI plugtests? | 46 of 46 | `python tests/interop/etsi.py` |
| lakers, Mbed TLS, OpenSSL, aiocoap and libcoap | Do other implementations work with ours? | 14 setups of server and gateway; DTLS of the gateway 26 checks, its Connection IDs 18; DTLS of the library 12 with shared keys and 24 with certificates in each language (26 in Rust); TCP 16, TLS 14, OSCORE with seven algorithms and `Proxy-Uri` 27, EDHOC 13, Q-Block 12, groups 11 | [`tests/interop`](../tests/interop) |
| The heap itself | Can an attacker fill the memory? | At most 29 MiB in 8 attacks, each in 2 modes | `cargo test --release --test memory_limits -- --nocapture` |
| Mutation testing | If someone breaks the code, do the tests see it? | First run on the server, client and parser: 999 of 1,401 changes caught, 92 missed, 13 did not end, 297 did not compile. We then added tests. Run on all modules, commit `12258ae`, 11 of 12 parts (one stopped): 1,407 changes that compile, 1,192 noticed (85%, with 20 tests that did not end), 215 missed, most in Q-Block, the server limits, EDHOC and groups. The programs in `tests/interop` do not count in this run. For example, only the test with aiocoap protects the signature of a group message. Then we added tests and tried the missed changes again. Our script cannot repeat 29 of them. Of the other 186, the tests noticed 156 and missed 30. We read those 30: about half cannot change what the code does | [`mutation.yml`](../.github/workflows/mutation.yml) |
| A second, simple server | Does our server do the same as a slow server of about 200 lines that only follows the rules? | 100,000 random conversations with 4.4 million requests: no difference. A run of 400,000 before the last repairs: no difference | `MODEL_RUNS=100000 cargo test --release --test model` |
| Our own server without a heap | Do both servers send the same bytes? | 6,000 conversations: no difference, except four that the RFCs permit | `cargo test --test fixed` |
| Simulated time | What happens in months, with crashes and damaged memory? | 120 days, 20,494 crashes, 94,309 replays: no number used two times, no replay accepted | `cargo test --release --features oscore --test simulation` |
| Small limits, loss, restarts, new addresses | Does a client ever get a wrong body? | 300,000 random networks: no | `SCENARIO_RUNS=300000 cargo test --release --test scenarios` |
| Simulated cluster | Does a command run two times if servers pause, crash and wake up again? | 400 clusters of 4 servers, 360,825 commands: no command ran two times and no number was used two times. 80,157 times the device got no clear answer. A store without compare-and-swap fails this test | `CLUSTER_RUNS=400 cargo test --release --features oscore --test cluster` |
| Three real gateways behind a load balancer that ignores affinity | Do sessions, uploads and Observe continue? | All checks pass | `python tests/interop/cluster.py PATH_OF_CID_CLIENT balance` |
| Mbed TLS clients while each gateway is replaced | Do the sessions move, and is an encryption number ever used two times? | 12 sessions with 3 cipher suites, 3 updates: no new handshake and no number two times. Each device asked 40 questions without repeating any, and in our last five runs none got lost. With a planted fault, the check fails | `python tests/interop/cluster.py PATH_OF_CID_CLIENT update` |
| The heap again | Does freed memory hold keys? | No key found, also for the shared key and the private key of DTLS. Optimized code with more OSCORE ciphers left two keys, and DTLS left both of its keys, until 2026-12-28 | `cargo test --release --features group,dtls,algorithms --test key_wipe` |
| Emulators of DynamoDB, Azure Tables and Firestore | Do the stores really compare before they write? | All three pass with the client library of the cloud. An emulator is not the cloud | `node deploy/function/test-stores.mjs aws azure gcp`, `stores_emulator.py` for Python |
| Miri, an interpreter for Rust | Is the code right on other processors? | The main tests pass on emulated big-endian (s390x) and 32-bit (i686) processors | the `processors` job in [`ci.yml`](../.github/workflows/ci.yml) |
| Wireshark | Does its dissector accept our messages? | 68 messages of two full sessions, in CI | `scripts/check_tshark.sh` |
| RFC 8613 and IANA | Do we give the published bytes and numbers? | Test vectors 4 to 8, and each registry entry | `cargo test --features oscore` |

Measured on 2026-12-24 and 2026-12-25 on an Apple computer. [CI](../.github/workflows/ci.yml) runs these checks for each pull request.
[Each night](../.github/workflows/nightly.yml), the fuzzers and the random tests search for longer, with new random numbers.
[Each Sunday](../.github/workflows/mutation.yml), mutation testing checks all lines. [SECURITY.md](SECURITY.md) has the result for each kind of attack.

## What the judges found

These faults were in the code while all of its own tests passed.

| Fault | Found by |
|---|---|
| **An attacker could fill about 600 MB** with 10,000 requests that have a token or options of 60,000 bytes. The limit counted requests, not bytes. | heap measurement |
| **A recorded "unlock" worked again after the server lost power.** The program had to save the state after each message, and nothing forced it. | attack test |
| **Our client could be made to deliver an upload that it never sent**, with blocks of two uploads. | attack test from the IETF draft |
| **A request of 12 bytes could send 1,047 bytes to a victim** with default settings. | attack test |
| One peer could use all places for uploads or for slow requests. | attack test |
| The first fix for large answers to false addresses could go 9 bytes over its limit. | our fuzzer |
| The first fix for uploads lost the rest of a large answer. | simulated bad network |
| The first fix for false addresses stopped aiocoap clients, which have no Echo option for plain messages. Now they get small blocks. | aiocoap |
| **Tokens of 9 to 12 bytes were refused.** RFC 8974 permits them. Three of our tests had the same mistake. | libcoap |
| Unfinished uploads stayed in memory after their time was over. | heap measurement |
| **A program that joined encrypted blocks as our instructions said could get a body that nobody sent**, if several servers shared one device. | attack test |
| A sensor record in JSON with `-0` in a field that the library does not know changed when it was written a second time. | our fuzzer |
| The gateway removed the path of each request. A change during development, never released. | aiocoap |
| Our client, our Q-Block client and OSCORE gave the program a response with an unknown critical option. The server accepted the path segments `.` and `..`. | [reading each rule of the RFC](RFC7252-RULES.md) |
| Any option that contained the byte `0xFF` was refused, and a message of 7 bytes could stop a debug build (version 0.1). | code review |

## Second round: we looked for faults that need many steps

All tests above passed when we started. Then we read each module as an attacker and built the simple server, the
simulated networks and the comparison of our two servers. These faults were in our code:

| Fault | Found by |
|---|---|
| **Our client could send a large upload again with an empty body**, if the server asked for a proof between two blocks of the answer. | reading |
| **Somebody with false addresses, or one busy client, could make the server forget the requests of others.** A repeated "unlock" then ran two times. | attack test |
| **The gateway let a removed device finish its handshake**, if the removal came at the same time. | attack test |
| **One device could end the sessions of other devices** in the gateway, or take the address of a different device. | attack test |
| Registrations at the same time went over the limit for observers. | attack test |
| Someone who opened many EDHOC exchanges locked out all others. | reading |
| `close()` in a handler stopped Node.js. A handler with an invalid answer gave no answer at all, in Python and TypeScript. | attack test |
| The last block of an upload destroyed the upload if its client was busy. | the simple server, first conversation |
| An upload failed if the answer to one block was lost and the client sent the block again with a new message ID. One block of a wrong size also ended it. | comparison of our two servers |
| Our client kept memory for old message IDs and could lose notifications. | reading |
| Q-Block stopped at a block without an ETag. | simulated bad network |
| The library did not build with Rust 1.82, which we promised at that time. | build with 1.82 |
| A credential with the same field two times was accepted, and the last one counted. It comes from your configuration, not from the network. | reading, after advice on CBOR parsers |
| A damaged saved number near the maximum became a small number in a release build. After one more restart, OSCORE could then use old numbers again. Our own storage format has a checksum, so this needs a different format. | reading |

## Third round: several servers for one device

We read all code again after the work on clusters and cloud stores. Each fault has a test that failed before the repair,
except where the table says something else. The faults in the cluster and the stores were never in a release.

| Fault | Found by |
|---|---|
| **Somebody inside the network could copy a "hello" between two gateways, send it from another machine and get the traffic of one gateway.** The records stay encrypted, but the devices lost their sessions. [SECURITY.md](SECURITY.md) said that this attack fails. That was wrong. | reading |
| **A command got lost if the database wrote it but its reply did not arrive.** The cloud libraries write again, get a conflict with their own first write, and we took it for a different server. The device got 5.03. | reading |
| **The gateway wrote a device key to its log** if the list of devices had a wrong form. A comment in the code said that this cannot happen. | strict lints, then reading |
| `{:?}` of an EDHOC session showed the secrets from which the OSCORE keys come. | reading |
| A renamed deployment got an empty table with the old keys, so old commands were valid again. | reading |
| More than 8 gateways on AWS would not find each other, because Cloud Map shows only 8 addresses. The module now permits 4. | reading, then the AWS documentation |

## Fourth round: the missing parts

| Fault | Found by |
|---|---|
| **A block of an old upload could enter the next upload** of the same device, in the new code for uploads across functions. An attacker had to hold the block back. Never released. | reading |
| With Firestore, a command could get an error instead of its answer if several functions wrote at the same moment: the database says "aborted", and our stores did not try again. The command did not run two times. Never released. | the Firestore emulator in CI |
| On Windows, our Python DTLS server never freed its port after `close()`, and most clients did not hear that it closed. asyncio there does not finish a close while a message is on its way. Never released. | CI on Windows |

The big-endian test also found a difference in `coap-lite` 0.13.3, which we use only for comparison: it reads large
option numbers in the wrong byte order there. We skip that comparison on such processors.

## Fifth round: two things at the same time

Every test passed again. The tests before this round did one thing after the other, with fast handlers and stores that work.
And our simple server had the same mistake as the real one, so the comparison of both saw nothing. Other faults that we
repaired since the fourth round are in the [changelog](../CHANGELOG.md).

| Fault | Found by |
|---|---|
| An observation that the client cancelled before the first answer began after that answer. Over TCP it stayed until the end of the connection. | reading, then the random recount of all tables and the fuzzer |
| `notify` in TypeScript and Python with a slow handler: an observer could keep an old state. | test with slow handlers |
| `notify` in Python: an error of one observer, for example of its store, stopped the notification of all others. | test with a store that fails |
| With encryption (OSCORE) inside DTLS, an observation got no more notifications after the device got a new address. | test that joins both |
| **If the store of `SecureApp` failed for a moment, the server gave no answer, and each request kept its place for 4 minutes.** A busy device got nothing in that time, also after the store worked again. | test with a store that fails |
| Many GETs made the server forget a command, which then ran again if it was repeated. Our comparison of servers showed this, and we had only written it down. | reading our own list of open faults |
| The gateway counted each IPv6 address, so one client with a /64 network had no real limit. We knew this one, it was in SECURITY.md. | reading |

## Sixth round: a factory with a bad network

We asked what a real plant does to the library: sensors that start again for each reading, a power cut for all of them, a
network that loses, repeats and reorders packets, web servers that close connections, and somebody who has the key of one
device. We also read the library, the packages and the gateway again. The [changelog](../CHANGELOG.md) has the smaller
faults.

| Fault | Found by |
|---|---|
| **A sensor that starts again lost readings.** It used an old message ID, so the server took the new reading for a copy, and said 2.04. | simulated sensors that start again for each reading |
| **Handshakes with certificates did not end if the network lost packets.** Of 80 clients of OpenSSL 4 with DTLS 1.3, 29 connected to our Python server, and now 79. | OpenSSL and libcoap over a network that loses 15% |
| libcoap with a shared key could not connect to a server that also has a certificate. | the same test |
| **1,500 sensors that connected to the gateway at the same moment ended the handshakes of each other.** Behind one address, the last ones needed 18 to 35 seconds, and now 4. With `COAP_RATE=0`, as if each had its own address, none had a session after 37 seconds, and now all after 1.5. | simulated power cut |
| **False hellos stopped all new devices, and datagrams with the false address of a plant stopped its sensors.** | attack test |
| **Strangers could fill the memory of the gateway without a key**, and one stolen key could take most places for uploads. | attack test with a measurement of the memory |
| **One client of the proxy could stop the name lookups of all others.** | attack test |
| The gateway lost readings if the web server ended an idle connection at the same moment. | reading, then sensors in the rhythm of the server |
| Linux dropped most messages of 1,000 sensors that sent at the same moment. A server in TypeScript needed 30 seconds for all of them, and now 6, or 0.1 with [one setting of the system](../README.md#the-gateway). | 1,000 sensors that all send within 5 ms, on Linux |
| **After each update of a gateway, devices got no answer for 5 seconds.** Of 1,000 sensors, about 480 had to repeat a message after each update, and now about 15. | a simulation of what AWS does in an update, with 1,000 sensors that send all the time |
| **In an update with many devices, many sessions got lost:** 2,195 of 4,000 with a tenth of a processor, and all above the limit of one gateway. Now none. | the same simulation, and a slow processor |
| **1,000 devices that downloaded the same file of 1 MB stopped the gateway.** The function ran for each block and returned the whole file: 1.7 GB of memory, and after 40 seconds nobody had the file. Now the function runs one time for each download, and all have the file after a minute. | a simulated firmware update |
| **An alarm waited until a large file was complete**, if the same client or the same proxy had a download or upload open: 10 seconds for 200 KB with 50 ms for each answer. | the program for a test plant on AWS, which measures how long each reading waits |
| **A file of 200 KB through the proxy failed each time** with 50 ms for each answer. The proxy did not prove its address, so it got blocks of 64 bytes. | the same measurement with a proxy |
| A revoked token (ACE) could work again if the device had more than 1,000 of them in memory. | reading |
| With Q-Block, a client got 5.03 after 64 uploads in 4 minutes, and all clients together after 256. | reading |
| Two of our repairs made new faults: a second hello in two pieces got no answer, and all devices behind one address shared a fixed limit. Never released. | test of small packets, and reading our own changes |
| **A review of all these repairs found five more faults in them.** Two devices without encryption behind one address could get a mix of two versions of a file. A false DTLS cookie was up to 5 times the work of none. One computer could end the address proofs of all others. After two lookups that a proxy program dropped, clients that do not know the Echo option got no more names. A download that stopped kept its memory. Never released. | review. Then for each fault a test that failed before the repair |
| Each false hello made a DTLS server with a certificate load its private key: 104 µs on an Apple M5, and now 12. | measuring the false cookies |

## What the proofs cover

Kani checks all possible inputs of a limited size, not examples ([`src/proofs.rs`](../src/proofs.rs)):

- A datagram of up to 10 bytes, or a TCP input of up to 9 bytes, cannot cause a panic, an integer overflow or a
  read out of bounds. Each byte of an accepted datagram belongs to exactly one field.
- The sum of option numbers cannot wrap. In libcoap 4.3.5b, option 65536 becomes option 0.
- The parser reads back what the encoder wrote: all types, codes, message IDs and option numbers, for messages with
  one option of 2 bytes.
- All 32-bit integers and all Block values survive encoding and decoding.
- The OSCORE replay window never accepts a sequence number two times. This one is by induction, so it is true for
  any number of messages.

The proofs do **not** cover longer datagrams (the fuzzers do), the server, the client, the cryptography or the
gateway. If you break the replay window or the option sum on purpose, the proofs fail. We tried it.

## Known differences from libcoap

The fuzzer permits only these, and each one is a line in
[`parse_vs_libcoap.rs`](../fuzz/fuzz_targets/parse_vs_libcoap.rs):

- libcoap refuses a message if a known option has a wrong length. We apply RFC 7252 section 5.4.3 one layer
  higher: ignore an elective option, answer 4.02 for a critical one.
- libcoap refuses an empty Uri-Query. RFC 7252 permits it.
- libcoap 4.3.5b refuses option 65535 and reads option 65536 as 0. We do the opposite.
- libcoap checks the options of signalling codes (7.xx), which are not for UDP.

## Still open

- **No independent person has reviewed the code**, and no expert has reviewed OSCORE, Group OSCORE, EDHOC and DTLS.
- Nobody uses it in production that we know of. In a real cloud account, only AWS (two short tests) and the Cloudflare Worker (without direct UDP) have run ([results](CLOUD.md#results)). [CLOUD.md](CLOUD.md) lists what is missing for each cloud.
- No test with real radio hardware (Thread, 6LoWPAN).
- [CHECKLIST.md](CHECKLIST.md) lists 22 properties, and what is missing in each.
- [SECURITY.md](SECURITY.md) lists the attacks that still work, in each area under "Open".
- After a crash of the server, a command can run two times (RFC 8613 Appendix B.1.2 has the same limit). Without OSCORE
  this also happens if the address of a device changes between two copies. Put your own command number in the message.
- An observer that goes away is removed only when the next notification fails.

If you find a fault, send the bytes: put them in `fuzz/seeds/messages` and open an issue.
