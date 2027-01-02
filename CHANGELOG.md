# Changes

## Not yet released

### Added
- CoAP over WebSockets (`coap+ws://` and `coaps+ws://`, RFC 8323) via [`Connection::new_ws`](src/connection.rs),
  [`bindings/shared`](bindings/shared), TypeScript `connect()` (Node built-in `WebSocket` and `tls` option for custom CA, SNI,
  and client certificates), and Python `connect()` (optional `[ws]` extra using BSD-3-Clause `websockets`, keeping zero base
  dependencies); tested against `libcoap` `coap-server -w` (`tests/interop/ws.py`), plus attack tests and a `connection_ws`
  fuzz target. New connect option `timeout` for WebSockets (default 60 s), and `Connection::take_progress`.

### Security
- **Encrypted uploads that several servers share could be mixed.** A program that joined blocks as `accept_blocks` described it
  could get a body that the device never sent, if somebody held back datagrams. The instructions now say which checks are
  necessary. New: `Request::upload_key`. A single server with `Endpoint`, the gateway and the packages were not affected.

### Fixed
- **A large upload over TCP could fail with libcoap.** If the settings of the server arrived after the first block, the client
  changed the kind of blocks during the upload. Now an upload keeps the kind that it started with. New:
  `Connection::set_max_send`.
- The server without a heap (`FixedServer`) now says how large a body it accepts (Size1) when it refuses an upload with 4.13
  (RFC 7252 section 5.9.2.9), as the server with a heap does.
- SenML in JSON: `-0` in a field that the library does not know keeps its sign. Before, it was read as 0, so a record changed
  when it was written a second time.

## 0.3.0 (2026-12-29)

### Added
- `dtls`: certificates with DTLS 1.2 and 1.3, Connection IDs, and devices that keep their session after a new address. ECDSA
  only. The feature now uses [our changed copy](dtls/PATCHES.md) of dimpl.
- DTLS in TypeScript (`serveDtls`, and `connect('coaps://…')`) and Python (`serve_dtls`, `connect("coaps://…")`).
- Six more algorithms for OSCORE (feature `algorithms`), also in TypeScript and Python. `Proxy-Uri` with OSCORE.
- CoAP over TLS: an example with rustls, tested with aiocoap and libcoap.
- `Endpoint::end_peer`: ends the observations of a peer that is gone.
- The gateway as a container image for Intel and Arm, on the registries of GitHub and AWS.

### Security
- **Forged answers.** While a request of our client waited for the one before it, a datagram with a false sender address could
  be its answer, and nobody had to guess a token. A proxy could store this answer for other clients.
- **DTLS: a flood of false hellos stopped all new devices**, in the gateway, `serveDtls` and `serve_dtls`. They remembered each
  sender for some seconds before it proved its address. Now a device costs no memory before that, unless its hello comes in
  pieces, and such a hello gives its place to a new one. A server with a certificate also loads its private key only after that,
  so a false hello needs 12 µs and not 104 (Apple M5).
- **Devices that connected at the same moment ended the handshakes of each other**, for example after a power cut. With 1,500
  behind one address, the last ones needed 18 to 35 seconds at the gateway, and now 4. Without the limit for one address
  (`COAP_RATE=0`), as if each had its own, none had a session after 37 seconds, and now all after 1.5.
- **Gateway: datagrams with the false address of a plant stopped its sensors**, because they used the rate limit of that address.
  Now each device has its own limit of `COAP_RATE`, in a cluster also at the other gateways after the first answer.
- **One stolen key with many sessions could stop the uploads of all others**, and push out their remembered commands. All
  sessions of a device, and without DTLS all ports of a network, now share the part of one client, also for slow requests and
  observations: the last quarter of the places is for others. New: `Endpoint::set_owner` and `DtlsServer::set_owner`.
- **Gateway on AWS: one stolen key could open sessions until the task had no memory.** A session needs about 95 KB, so the
  default of 10,000 sessions did not fit in 512 MB. The AWS and Azure modules now have 1 GB and
  set `COAP_MAX_SESSIONS` to 2,000. The larger memory costs a little more.
- **Gateway: devices that downloaded large files stopped it.** For each block of 1,024 bytes the function ran again and returned
  the whole file, and the gateway made a tag from all its bytes. With 1,000 devices and a file of 1 MB, the gateway needed 1.7 GB of
  memory, more than an AWS task has, and nobody had the file after 40 seconds. Each reading of the other sensors needed 1 second. Now
  the gateway keeps an answer to GET above 16 KB until the device has its last block. All have the file after a minute, with
  470 MB. If 64 MB of different files are open, the next device gets 5.03, and Max-Age says when to try again.
- **Gateway: strangers could use up the memory without a key.** Pieces of large messages used 1.2 MB in each handshake that
  never ended. Now all messages of one handshake can have 32 KB, with its certificates.
- Gateway: a hello that comes in pieces, for example because of small packets or the large keys of new OpenSSL versions, used
  memory before the device proved its address. Now the first piece gets the question for the cookie. It needs about 100 bytes.
- **Proxy: one client could stop the name lookups of all others** with names that have a slow DNS server. In TypeScript and
  Python, a client now has two lookups at a time, and all share an answer for 30 seconds. While two names of clients without an
  address proof are open, the next such client gets 4.01 with an Echo option, also in Rust. New: `uri::network` and `Endpoint::peer`.
- Proxy: observations of the same resource with different Hop-Limits stayed at the server after all clients were gone, and a
  2.03 could make the cache larger than its limit.
- **A missing secret is an error.** `token: undefined` in TypeScript and `token=None` in Python opened the function to everyone,
  for example without the variable `COAP_TOKEN`. Leave the option out if you want no token.
- **`revoke` of a device without keys is an error.** It did nothing and said nothing, so a device whose keys you deleted
  first could go on while a server had them in memory. Revoke first, then delete the keys.
- **A revoked token (ACE) could work again.** A device remembers 1,000 revoked tokens. With more, it forgot the oldest one, also
  if this one was still on the newest list of the authorization server. Now the tokens of the newest list are the last to go.
- Gateway: one device or IP address gets a quarter of `COAP_MAX_IN_FLIGHT`. Before, one with slow requests could take all.
- Gateway: an IPv6 network (/64) counts as one address for `COAP_RATE` and `COAP_MAX_IN_FLIGHT`.
- `Endpoint`: if the store for large answers is full, the oldest one goes. Before, new clients got 4.08 after their command ran.
- `RenewApp` and `TokenApp` with `serveUdp` or `serve_udp`: each observation that ended stayed in memory until the end of the
  program.

- Keys stayed in freed memory: the shared key and the private key of DTLS, and two OSCORE keys in optimized builds with the
  feature `algorithms`. Now they are erased.

### Fixed
- The npm package had no licence texts of the other projects whose code it contains. Now `LICENSE-THIRD-PARTY.txt` in each package
  and in the image has them.
- **A sensor that starts again no longer loses readings.** Some libraries for small devices begin with the same message ID
  each time. The server then took the next reading for a copy of the first one, for 4 minutes: it answered 2.04 and did not
  call your handler. Now a copy must also have the same bytes. `FixedServer` and `Client` had the same fault.
- **An alarm no longer waits for a large file.** Our clients sent nothing else until a download or an upload was complete: with
  50 ms for each answer, a reading waited 10 seconds for a file of 200 KB. In a proxy, the file of one client also stopped the
  requests of all others to that server. Now other requests go between two blocks, but with four large files open, they wait
  for one of them. Two uploads, and two requests for the same address, still go one after the other. With a server that first
  acknowledges and answers later, they did not.
- **Large files through the proxy.** The proxy did not prove its address to the server, so a server of this library sent it
  blocks of 64 bytes: 200 KB with 50 ms for each answer ended with 5.04 after 50 seconds, and now needs 11. For the same
  reason, a client without the Echo option could not observe through the proxy.
- After a 4.29 for one `Proxy-Uri`, `Client` sent nothing to the other addresses of that proxy until the time was over.
- An encrypted upload above 65,535 bytes fails, because AES-CCM takes no more. Now the error says so.
- **DTLS over a network that loses packets.** With certificates, about 1 of 9 handshakes never ended if the other side
  repeated its messages in other pieces, as OpenSSL does. With a shared key, a session could be open but give no more messages
  after the 30th. A device that sent data at once could stop its own handshake. In DTLS 1.3, a few copies of a hello used all
  retries of the server. If the pieces of a hello changed their order, the handshake often ended: of 80 clients of OpenSSL 4 with
  DTLS 1.3, 29 connected to our Python server, and now 79. And a late copy of a hello could stop a new session for 40 seconds.
- **libcoap with a shared key could not connect to a server that also has a certificate**, if its OpenSSL has DTLS 1.3. Our
  DTLS 1.3 has no shared keys, so such a device gets DTLS 1.2 now.
- DTLS 1.2: a device that has no cipher or no extended master secret for this server gets an alert. Before, it got no answer.
- DTLS 1.3: a device with a wrong or old cookie gets an alert. Before, it got no answer.
- DTLS 1.3: an ACK lists the records in increasing order, as RFC 9147 section 7 says.
- Gateway: if our last packet of the handshake got lost, a device with a Connection ID waited 30 seconds. It gets the packet
  again now.
- DTLS 1.3: a message that asks for more Connection IDs, or gives a new one, was an error.
- A server with more than 265 messages each second to all its clients used a message ID again too early, and a client could
  ignore a notification. Now each client has its own numbers.
- `Endpoint` always remembers the newest proof of an address. Before, one computer with 10,000 ports could fill the list, and all
  new clients had to prove their address again for each request.
- The gateway remembers 100,000 requests. Before, with more than 40 commands each second, a command that a device repeated
  after some minutes could run again.
- **Gateways in a cluster: after each update, devices got no answer for 5 seconds.** The gateway that has the sessions of a
  stopped one still sent their packets there. Of 1,000 sensors that send every 5 seconds, about 480 had to repeat a message
  after each update, and waited up to 9 seconds. Now these are about 15, with one repetition.
- **Gateways in a cluster: in an update with many devices, many of them lost their session**, and noticed it only after up to 93
  seconds. One gateway gets the sessions of all others, but it had place for only `COAP_MAX_SESSIONS`, and all had to arrive in
  3 seconds: with a tenth of a processor, 2,195 of 4,000 got lost, and with a whole one 9,807 of 16,000. Now none. A moved session
  needs 4 KB and not 95, so there is place for 10 times `COAP_MAX_SESSIONS`, and the old gateway goes on until all have arrived.
- Gateway: a gateway that stops wrote "moved" in its log for sessions that had no place at the next one. Now it counts them as
  lost.
- Gateway: if no function listens at the address, the device gets 5.03 with a time to try again. Before, it got 5.02.
- **Gateway: a reading was lost, with 5.02, if the web server ended an idle connection at the same moment.** With a server that
  waits 2 seconds, as gunicorn does, and sensors that send every 2 seconds, these were 16 of 5,400 readings, and now none. The
  gateway uses a connection again only within 1 second.
- **Many devices at the same moment, for example after a power cut.** Linux dropped all datagrams after the first 220, before
  our servers could read them. When 1,000 sensors sent at one moment, a server in TypeScript needed 30 seconds for all of them,
  and one in Python 14. Now both need 6 seconds: the gateway, the servers of both packages and the proxies ask for more space,
  and get twice as much with the usual settings of Linux. With `sysctl -w net.core.rmem_max=4194304`, nothing got lost, and all
  had their answer after 0.1 seconds.
- `QServer` (Q-Block): a finished transfer kept its place for 4 minutes, so a client got 5.03 after 64 uploads in that time, and
  all clients together after 256. Now it makes place for a new one. A request that your program never answers is forgotten.
- `FixedServer`: a notification has the block size that the client asked for.
- An error in `SecureApp` outside your handler, for example a store that does not answer, gave the client no answer, and each such
  request kept its place for 4 minutes. With 64 of them, the device was locked out. Now it gets 5.00 at once, also over WebSocket.
- `Endpoint` with a full table forgets GET and FETCH before commands. Before, 10,000 reads made a repeated POST run again.
- An observation that the client cancelled before the first answer began after that answer. Over TCP it stayed until the end of
  the connection. The same happened for a DTLS peer that was gone before the answer.
- `notify` in TypeScript and Python with a slow handler: an observer could keep an old state, if the resource changed before
  its first answer, or changed two times. Now the newest state arrives last.
- `notify` in Python told one observer after the other, so an error of one, for example of its store, stopped it for all others.
  Now all get it at the same time, and `notify` raises the first error at the end. In TypeScript, it also waits for all now.
- `SecureApp`, `RenewApp` and `TokenApp`: `notify` raised "this request is over" if a client renewed or ended its observation
  while the handler ran. In Python, the observers after it got nothing.
- `SecureApp`, `RenewApp` and `TokenApp` over DTLS: an observation got no more notifications after the device got a new address.
- `DtlsClient::new` took 2.4 ms, because each one tested the built-in cryptography. Now a program does this one time.
- A payload that is not UTF-8 or not JSON gets 4.00 from `text()` and `json()` of the apps in Python and TypeScript. Python gave
  5.00 and accepted `NaN`, and TypeScript replaced the damaged bytes without a sign.
- CBOR that Python or JavaScript has no value for, for example a map with the keys 1 and 1.0, gets 4.00 from `cbor.decode`, and
  not 5.00 with an error in your log.
- An encrypted command (OSCORE) with an answer above 512 bytes ran again for each block that a client asked for, and our own
  clients reported an error after it ran. Now servers keep the last 8 large answers, and give the other blocks from there.
  With `SecureApp` and answers above 8,000 bytes, the outer server makes the blocks: our clients can read them, libcoap cannot.
- `SecureApp` refused encrypted uploads above 1,024 bytes over UDP. It forgot the answers of 4 requests at the same time. Now
  it keeps the last 8.
- `SecureApp` with `serveUdp` or `serve_udp`: clients can observe. A device can have 8 observations. For one more, the oldest
  one ends, first those with a newer one for the same path.
- `RenewApp`: several first requests of a new client at the same time. Before, only one of them worked.
- The clients in TypeScript and Python observe again 5 to 15 seconds after a state becomes stale, for example after a
  restart of the server. If nothing changes, that is one more request about each `Max-Age` (60 seconds without the option).
- TypeScript and Python: a body that is not JSON gets 4.00 and not 5.00, and `/.well-known/core` has each attribute one time.
  `fetch` and `azure` stop to read a body at 2 MB.
- `proxy`: a client could get the old content after its own change, from a request that was on its way during the change. And
  a stored answer that had to go while the server checked it gave 5.02.
- `FixedServer`: a block of an upload in GET or DELETE gets 4.00, like from `Endpoint`, and not 2.31.
- FETCH with an answer in blocks: a client can leave out the query when it asks for the next block (RFC 7959 section 3.3).
  aiocoap does, and our own client after a large query. Then the server ran an empty query. Now all servers keep the answer,
  also the encrypted ones. This also concerns DNS over CoAP. `Endpoint` keeps them apart from the answers to commands, with
  the same limits again (`max_transfers`, `max_transfer_bytes`).
- `FixedServer`: a repetition of the last block of a FETCH got 4.08. It gets the answer now, and needs a slot for that.
- `Client`: a block with a wrong size could look like the full body, or made the client wait for the timeout. And 2.31 without
  an upload looked like a success. All three are `Failed` now.
- `Connection`: the last block of a body can be larger than the block size, as over UDP. The last block of an upload never
  gets an older answer.
- `RenewApp` and `TokenApp` around an app that sends its own updates, for example a `ResourceDirectory`: with 2,000 observers,
  one change stopped the server for about a second. The time grew with the square of their number.
- OSCORE: nobody can observe a command, and the answer to a request that did not ask to observe is never a notification.
- `Client`: a message that nobody asked for could make it refuse a real answer with the same message ID for 4 minutes.
- The feature `dtls` stopped the program if it ran in the first second after the clock started, for example in Node.
- `senml` in JSON changed integers outside the range of `i64` to floating-point numbers, in fields that RFC 8428 does not
  define. Now it keeps all integers that CBOR can write.
- Proxy: after a server started again, its observations never came back while one client still observed.
- Telemetry: a measurement that is too large for the service gets 4.13. Before, the device got 5.03 and sent it again and again.
  For Kinesis, the limit is now 1 MB and not 4 MB: a stream takes 1 MiB for one record by default, and by the documentation of
  AWS, one larger record is an error of the whole call, with the measurements of other devices. If your stream has a higher
  limit, set `maxBytes` or `max_bytes` of the sink.
- Directory: each renewal of a registration sent the full lists to all observers of a lookup. Now only a change does. And a
  registration above the memory limit is refused before the memory is used.
- TypeScript: a state that is good for more than 24 days made `observe` and `serveProxy` run a timer each millisecond.
- Python: a handler, `permit` or a telemetry service that raises `asyncio.CancelledError` gave the client no answer, and its
  request kept its place for 4 minutes. And `PubSubSink` waits 30 seconds for all records of a call, not for each one.
- An error in `onConnect` ended the Node program. In Python, the error of `on_connect` lost the messages after it.
- TypeScript and Python: a path with a space or a letter such as "ü" made `/.well-known/core` invalid. Now it is encoded.
- A payload in GET, DELETE or 2.03 (Valid) is ignored, as RFC 7252 section 5.5 says. Before, your program got it.
  `Endpoint` and `Connection` now answer 4.00 to a GET or DELETE with a payload in several blocks.

## 0.2.0 (2026-12-25)

On npm only.

### Added
- Several gateways that work as one, and stores that several functions share (`SecureApp`).
- UDP on Cloudflare Workers, with one Durable Object for each device.
- Q-Block, EDHOC, Group OSCORE, and a server that needs no heap.
- `link` (RFC 6690) and `http` (RFC 8075).
- `connection`: CoAP over TCP for clients and servers (RFC 8323), also inside a TLS stream that you open.
- `dtls`: DTLS 1.2 with shared keys for clients and servers, in Rust. The [dimpl](https://github.com/algesten/dimpl) crate
  does the handshake. This feature needs Rust 1.89.
- `proxy` is now a full forwarding proxy with a cache and shared observations.
- `rd`: a Resource Directory, and the device that registers in it (RFC 9176).
- `ace`: access tokens, rights and revocation (RFC 9200, 9203, 9237, 9770).
- `renew`: new OSCORE keys after each restart, for devices that cannot save a counter (RFC 8613 Appendix B.2).
- `dns`: DNS over CoAP (RFC 9953). `stateless`: requests that need no memory (RFC 8974).
- `cbor`, `senml`, `multipart`, `problem` and `uri`. The client obeys 4.29 (RFC 8516).
- In TypeScript and Python: a client, `RenewApp`, `TokenApp`, `ResourceDirectory`, a proxy, DNS over CoAP, SenML,
  multipart, problem details, CBOR and stateless tokens.
- Fuzzing against libcoap, Kani proofs, ETSI tests, simulations and weekly mutation testing.
- Test packets for other CoAP libraries in `vectors`.

- `SecureApp` for Python, and large uploads and Observe in both languages.
- Push to quiet devices over WebSockets, on Workers and Azure Web PubSub.
- `Telemetry`: batches to Kinesis, IoT Core, Event Hubs, Pub/Sub and Cloudflare Queues.
- Gateways give their DTLS sessions to another gateway when they stop, if the device uses Connection IDs.
- A release workflow for crates.io, npm and PyPI. The first npm version was published by hand.

### Changed
- **Rust 1.88 is necessary** (before: 1.82). The crates below `p256` 0.14 need it.
- Servers send only small answers until a client proves its address. `verify_addresses` changes that.

### Security
- `aes` 0.9, `ccm` 0.6, `hkdf` 0.13 and `sha2` 0.11: the generation that fits `p256` 0.14.
- `p256` 0.14 instead of 0.13, because of
  [RUSTSEC-2026-0387](https://rustsec.org/advisories/RUSTSEC-2026-0387): operations that should always take the same time
  could depend on secret values. EDHOC and Group OSCORE use this crate.
- Derived keys are erased from the heap after use.
- 35 faults in our own code: [the list](docs/EVIDENCE.md#what-the-judges-found).

## 0.1.0

The first parser and encoder.
