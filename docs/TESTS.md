# Tests

## When they run

| When | What runs | Where |
|---|---|---|
| Before a commit, about a minute | format, lint, all Rust tests with fewer random cases | your computer: `scripts/check.sh` |
| Each pull request | everything above, with a short fuzz run | [GitHub](../.github/workflows/ci.yml) |
| Each night | 18 fuzz targets for 25 minutes in each of 2 modes, 1.2 million random conversations, as many networks and 120,000 simulated clusters | [GitHub](../.github/workflows/nightly.yml) |
| Each Sunday | mutation testing of all lines | [GitHub](../.github/workflows/mutation.yml) |

`scripts/check.sh clean` deletes the build output.

- **Fuzzing:** libcoap and our parser read the same random bytes. 18 fuzz targets, each with and without debug checks. One of
  them gets behind the encryption, where random bytes never come.
- **After a crash:** `scripts/fuzz.sh` runs the input again alone, makes it smaller, and lists the failures by place.
  `scripts/fuzz_coverage.sh` shows what no input reaches, each night in the summary of the run.
- **Proofs:** Kani checks 7 properties for all inputs of a limited size.
- **Bad networks:** loss, restarts, new addresses, and 120 simulated days with crashes and damaged memory.
- **Other processors:** emulated big-endian and 32-bit, with Miri.
- **Mutation testing:** each week we break the code on purpose and look if a test notices.

## What they check

| What | Where |
|---|---|
| The code that a new user copies from the README: the one-minute try and the cloud functions, run on each pull request | [`readme.py`](../tests/readme.py) |
| RFC examples, and messages that version 0.1 handled wrongly | [`rfc7252_unit_tests`](../tests/rfc7252_unit_tests.rs), [`parser_regressions`](../tests/parser_regressions.rs) |
| Random and damaged messages, compared field by field with the `coap-lite` parser | [`codec_properties`](../tests/codec_properties.rs) |
| Server side of 28 scenarios from the ETSI CoAP#4 list, our own reading | [`etsi_scenarios`](../tests/etsi_scenarios.rs) |
| Simulated networks with 25% loss, duplicates and reordering: a request never runs two times | [`network_scenarios`](../tests/network_scenarios.rs) |
| 41 attacks with well-formed messages | [`attacks`](../tests/attacks.rs) |
| Our parser and libcoap with the same random bytes; random sequences for the server and the client | [`fuzz`](../fuzz) |
| Proofs for all inputs of a limited size | [`proofs.rs`](../src/proofs.rs) |
| The heap during 8 attacks | [`memory_limits`](../tests/memory_limits.rs) |
| A plant with 1,500 sensors behind one address, after a power cut, in an update of all gateways, and under attack: false hellos, false datagrams, a stolen key | [`plant.py`](../tests/interop/plant.py) |
| aiocoap clients over a network that loses 15% of the packets | [`chaos.py`](../tests/interop/chaos.py) |
| A simple server as the reference, random networks with small limits, simulated months with crashes | [`model`](../tests/model.rs), [`scenarios`](../tests/scenarios.rs), [`simulation`](../tests/simulation.rs) |
| Both of our servers send the same bytes in random conversations | [`fixed`](../tests/fixed.rs) |
| Each server (UDP, without a heap, TCP, WebSocket, one datagram, Q-Block, encrypted) does the same for each method with each pair of options and blocks. The test lists the permitted differences. A new server belongs there | [`servers_agree`](../tests/servers_agree.rs) |
| Two requests that mean the same get the same bytes: one also has options that the server must ignore | [`twins`](../tests/twins.rs) |
| Each client (UDP, TCP, Q-Block) does the same for each kind of answer with each pair of options | [`clients_agree`](../tests/clients_agree.rs) |
| Clock jumps, largest block numbers, wrong UTF-8 | [`pockets`](../tests/pockets.rs) |
| CoAP over TCP: streams cut at any byte, bodies up to 40 kB in both directions, peers that never read | [`connection`](../tests/connection.rs) |
| CoAP over WebSockets: framing, Block/BERT, Observe, and adversarial frames | [`connection_ws`](../tests/connection_ws.rs) |
| CoAP over TCP, TLS and WebSockets with aiocoap and libcoap | [`tcp.py`](../tests/interop/tcp.py), [`tls.py`](../tests/interop/tls.py), [`ws.py`](../tests/interop/ws.py) |
| Floods, limits, bad uploads, expiry | [`network_scenarios`](../tests/network_scenarios.rs), [`server_rules`](../tests/server_rules.rs) |
| The independent aiocoap client against ten server setups | [`tests/interop`](../tests/interop) |
| The independent libcoap client with DTLS: wrong keys, false certificates, removed devices, loss, floods, shutdown | [`secure.py`](../tests/interop/secure.py) |
| DTLS attacks: false addresses, replay, damaged records, handshake floods | gateway: [`dtls.rs`](../gateway/src/dtls.rs), library: [`dtls`](../tests/dtls.rs), and with random attacks [`dtls`](../fuzz/fuzz_targets/dtls.rs) |
| DTLS of the library with libcoap, as client and as server, in three languages | [`dtls.py`](../tests/interop/dtls.py) |
| Certificates: DTLS 1.2 and 1.3 with OpenSSL and libcoap, false servers and false devices, and a network that loses 15% of the packets, in three languages | [`dtls_certificates.py`](../tests/interop/dtls_certificates.py), [`dtls_certificates`](../tests/dtls_certificates.rs) |
| DTLS in TypeScript and Python: refused settings, a new address, removed devices, restarts | [`dtls.test.mjs`](../bindings/typescript/test/dtls.test.mjs), [`test_dtls.py`](../bindings/python/tests/test_dtls.py) |
| The tests of dimpl for our copy of it, and Connection IDs | [`dtls/tests`](../dtls/tests) |
| Cloud modules with mock APIs, and each function package as its platform calls it | [`deploy`](../deploy) |
| Exact limits and rare paths that mutation testing showed were unguarded, and a recount of all memory counters after each random step | [`precise_rules`](../tests/precise_rules.rs), [`endpoint_audit`](../src/endpoint_audit.rs) |
| OSCORE test vectors of RFC 8613, replay, and every single-bit change of a message | [`oscore`](../tests/oscore.rs) |
| Encrypted requests with bodies up to 9,000 bytes over a network that loses, repeats and mixes messages: each command runs one time at most | [`bodies`](../fuzz/fuzz_targets/bodies.rs) |
| `SecureApp` of both packages with libcoap, large bodies in both directions | [`store.py`](../tests/interop/store.py) |
| OSCORE, Observe, Echo and our client with aiocoap and libcoap | [`oscore.py`](../tests/interop/oscore.py) |
| Our option, code and Content-Format tables against the IANA registries | [`registry`](../tests/registry.rs) |
| Each claim of the demo page, and the page itself in Chrome | [`claims.rs`](../demo/tests/claims.rs), [`page.py`](../demo/tests/page.py) |
| Packets of published faults, every cut and every changed bit of them, while a healthy request waits | [`cve_class_regressions`](../tests/cve_class_regressions) |
| Five CoAP libraries with the same packets: [results](LIBRARIES.md) | [`tests/libraries`](../tests/libraries) |
| Servers with three CoAP libraries under the same load: [results](SERVERS.md). Not in CI | [`tests/servers`](../tests/servers) |
| A proxy with its cache: loops, wrong servers, shared observations | [`proxy`](../tests/proxy.rs), [`proxy.py`](../tests/interop/proxy.py) |
| A directory of devices, with hostile devices | [`rd`](../tests/rd.rs), [`rd.py`](../tests/interop/rd.py) |
| Access tokens: false, old, revoked and foreign ones | [`ace`](../tests/ace.rs), [`ace.py`](../tests/interop/ace.py) |
| New keys after a restart, in random histories of loss, repetition and restarts, and with libcoap | [`renew`](../tests/renew.rs), [`renew.py`](../tests/interop/renew.py) |
| DNS over CoAP, also with false and damaged DNS answers | [`dns`](../tests/dns.rs), [`dns.py`](../tests/interop/dns.py) |
| CBOR, SenML, multipart and problem details | [`data_formats`](../tests/data_formats.rs) |
| The client, directory, proxy, tokens and key renewal in TypeScript and Python, over real sockets | [`network.test.mjs`](../bindings/typescript/test/network.test.mjs), [`test_network.py`](../bindings/python/tests/test_network.py) |
| The same in both packages with aiocoap and libcoap: 58 checks for each language | [`programs.py`](../tests/interop/programs.py) starts them for `renew.py`, `ace.py`, `dns.py`, `proxy.py` and `rd.py` |
| Link lists and the translation to HTTP | [`links_and_http`](../tests/links_and_http.rs) |
| EDHOC with lakers and aiocoap, Q-Block with libcoap, groups with aiocoap | [`edhoc.py`](../tests/interop/edhoc.py), [`qblock.py`](../tests/interop/qblock.py), [`group.py`](../tests/interop/group.py) |
| DTLS Connection IDs with Mbed TLS: gateway and library | [`cid.py`](../tests/interop/cid.py), [`cid_library.py`](../tests/interop/cid_library.py) |
| The 46 ETSI tests of the Eclipse Californium checker | [`etsi.py`](../tests/interop/etsi.py) |
| Wireshark's dissector reads our messages (CI) | [`check_tshark.sh`](../scripts/check_tshark.sh) |
| Keys in freed memory | [`key_wipe`](../tests/key_wipe.rs) |
| Gateways that are replaced while devices talk to them | [`cluster.py`](../tests/interop/cluster.py) |
| Push over a WebSocket, and a queue that joins measurements, in the Workers runtime | [`worker_sockets.mjs`](../tests/interop/worker_sockets.mjs), [`queue.mjs`](../tests/interop/queue.mjs) |
| TypeScript and Python serve one device from one store | [`test_secure.py`](../bindings/python/tests/test_secure.py) |
| Packets that other libraries can use too | [`vectors`](../vectors) |

## Run them

```bash
cargo test --features group,dtls,algorithms
```

The packages need Node 20 or later, `wasm-pack` and `maturin`:

```bash
cd bindings/typescript && npm ci && npm run build && npm test
```

```bash
pip install ./bindings/python pytest && pytest bindings/python/tests
```
