# RFC coverage

Checked on 2026-12-28 against the [RFC Editor index](https://www.rfc-editor.org/rfc-index.xml) (newest: RFC 10107) and the
[IANA CoRE Parameters](https://www.iana.org/assignments/core-parameters/) registries.

- **Yes**: the library does it, and a test in this repository checks it.
- **Part**: the text says what is missing.
- **Names only**: the numbers are in our tables and you can send the messages. The library does not apply the rules.
- **No**: you must write it, or use a different library.

"Yes" is about the parts of an RFC that a client or server needs. It is not a certificate of conformance.

## Core protocol

| RFC | Subject | Status | Notes |
|---|---|---|---|
| [7252](https://www.rfc-editor.org/rfc/rfc7252) | CoAP | Part | Client, server and forwarding proxy with a cache. `dtls` has DTLS 1.2 and 1.3 with ECDSA certificates, and shared keys with 1.2, in all three languages, tested with libcoap in both roles. **Missing:** raw public keys. [The rules one by one](RFC7252-RULES.md), with the open ones. |
| [7641](https://www.rfc-editor.org/rfc/rfc7641) | Observe | Part | Client, server and proxy in all three languages. In cloud functions with OSCORE (`SecureApp`), if you have a way to the device, such as a WebSocket. Not through the gateway. |
| [7959](https://www.rfc-editor.org/rfc/rfc7959) | Block-wise transfer | Yes | Uploads and downloads, client and server. |
| [7967](https://www.rfc-editor.org/rfc/rfc7967) | No-Response | Yes | Server. A client can add the option, but still waits for its timeout. |
| [8132](https://www.rfc-editor.org/rfc/rfc8132) | FETCH, PATCH, iPATCH | Yes | Your handler applies the patch. |
| [8323](https://www.rfc-editor.org/rfc/rfc8323) | TCP, TLS, WebSockets | Part | TCP client and server in Rust, tested with aiocoap and libcoap. For TLS you supply the stream: [the example](../examples/tls) uses rustls, and is tested with aiocoap and libcoap. TCP is not in TypeScript, Python or the gateway yet. WebSockets: a client in TypeScript and Python, tested with libcoap. A server only in Cloudflare Workers and Azure Web PubSub, from the TypeScript package. In Rust, `Connection::new_ws` without the socket. |
| [8516](https://www.rfc-editor.org/rfc/rfc8516) | 4.29 Too Many Requests | Yes | Until the time of the server is over, the client answers the same request by itself with the 4.29 and sends nothing. |
| [8768](https://www.rfc-editor.org/rfc/rfc8768) | Hop-Limit | Yes | In `proxy`, in all three languages. |
| [8974](https://www.rfc-editor.org/rfc/rfc8974) | Extended tokens | Part | Tokens of 0 to 65,804 bytes on all transports. `stateless` keeps the state of a request in its token, encrypted, in all three languages. **Missing:** `client` does not use it. You send those requests yourself. |
| [9175](https://www.rfc-editor.org/rfc/rfc9175) | Echo, Request-Tag | Part | Echo and Request-Tag in client and server. A new token for each message. On by default in the UDP servers and the gateway. The proxy proves its own address, but only its client can say that a request is new. **Missing:** a cloud function never asks for an Echo value itself. The gateway or the UDP server in front does it. |
| [9177](https://www.rfc-editor.org/rfc/rfc9177) | Q-Block | Part | Rust client and server, tested with libcoap. Not in TypeScript, Python or the gateway. |
| [9876](https://www.rfc-editor.org/rfc/rfc9876) | Content-Format registry | Yes | A test compares our table with the IANA registry. |
| [10020](https://www.rfc-editor.org/rfc/rfc10020) | Group communication | Part | Rust. Multicast requests, random delay, no error answers. No group discovery and no observation of a group. |

## Discovery, mapping and data formats

| RFC | Subject | Status | Notes |
|---|---|---|---|
| [6690](https://www.rfc-editor.org/rfc/rfc6690) | Link Format | Yes | `link` reads, writes and filters lists in Rust. TypeScript and Python write `/.well-known/core`, without a filter. |
| [8075](https://www.rfc-editor.org/rfc/rfc8075) | HTTP to CoAP mapping | Part | `http` translates status codes, methods and media types. It has no HTTP server and no address mapping. The gateway does not use it: it carries CoAP messages in HTTP. |
| [8428](https://www.rfc-editor.org/rfc/rfc8428) | SenML | Part | `senml` reads and writes JSON and CBOR, in all three languages. No XML and no EXI. |
| [8798](https://www.rfc-editor.org/rfc/rfc8798), [9100](https://www.rfc-editor.org/rfc/rfc9100) | More SenML units, and SenML versions | No | `senml` accepts only version 10. A record that uses the units of RFC 8798 needs version 26, so it is refused. |
| [9193](https://www.rfc-editor.org/rfc/rfc9193) | Content-Format in SenML | Part | The fields `ct` and `bct` are kept as unknown fields. The library does not use them. |
| [8710](https://www.rfc-editor.org/rfc/rfc8710) | Multipart | Yes | `multipart`, in all three languages. |
| [8790](https://www.rfc-editor.org/rfc/rfc8790) | FETCH and PATCH with SenML | Yes | `senml`, for JSON and CBOR, in all three languages. |
| [9176](https://www.rfc-editor.org/rfc/rfc9176) | Resource Directory | Yes | Directory and device: `rd` in Rust, `directory` in TypeScript and Python. Each language is tested with aiocoap in both roles, and with libcoap for lookups. |
| [9254](https://www.rfc-editor.org/rfc/rfc9254), [9997](https://www.rfc-editor.org/rfc/rfc9997) | YANG in CBOR, and its number ranges | Names only | |
| [9290](https://www.rfc-editor.org/rfc/rfc9290) | Problem details | Yes | `problem`, in all three languages. |
| [9953](https://www.rfc-editor.org/rfc/rfc9953) | DNS over CoAP | Part | `dns`, client and forwarder, in all three languages. aiocoap is the client in our test, and the DNS server is a small program of ours. **Missing:** discovery with SVCB records, and Observe. |

## Security

| RFC | Subject | Status | Notes |
|---|---|---|---|
| [8613](https://www.rfc-editor.org/rfc/rfc8613) | OSCORE | Yes | Gives the same bytes as vectors 4 to 8 of Appendix C; works with aiocoap and libcoap. Uploads in blocks in TypeScript and Python (`SecureApp`). Safe after power loss (B.1). New keys after each restart (B.2) in `renew`, in all three languages, tested with libcoap in both roles. The clients in TypeScript and Python can encrypt too. Seven algorithms, and `Proxy-Uri`. An encrypted upload has at most 65,535 bytes. **Missing:** with `SecureApp`, a command with a larger answer runs, and then the client gets 5.00. A GET can get more. No independent review. |
| [9146](https://www.rfc-editor.org/rfc/rfc9146) | DTLS Connection ID | Yes | In the library and in the gateway, tested with Mbed TLS. |
| [9853](https://www.rfc-editor.org/rfc/rfc9853) | DTLS return routability check | No | A server sends only small answers to a new address until the device proves it with an Echo option. See [the cloud guide](CLOUD.md). |
| [9147](https://www.rfc-editor.org/rfc/rfc9147) | DTLS 1.3 | Part | `dtls`, in all three languages, tested with OpenSSL 4.1 in both roles. Connection IDs are tested only between our own client and server. **Missing:** shared keys, raw public keys, 0-RTT. Not in the gateway. No independent review. |
| [9528](https://www.rfc-editor.org/rfc/rfc9528) | EDHOC | Part | Rust. Method 3 with cipher suite 2 only. Gives the messages of the RFC 9529 example; works with lakers. No independent review. |
| [9668](https://www.rfc-editor.org/rfc/rfc9668) | EDHOC with OSCORE | Part | The combined request (option 21), tested with aiocoap. |
| [9952](https://www.rfc-editor.org/rfc/rfc9952) | ALPN for CoAP over DTLS | No | |
| [10021](https://www.rfc-editor.org/rfc/rfc10021) | Group OSCORE | Part | Rust. Group and pairwise mode with ES256, tested with aiocoap. No key distribution. No independent review. |

## Access control and certificates

| RFC | Subject | Status | Notes |
|---|---|---|---|
| [9200](https://www.rfc-editor.org/rfc/rfc9200) | Access tokens (ACE-OAuth) | Part | `ace`: authorization server, client and device, in all three languages. The device is tested with an authorization server and a client that do not use our code. In TypeScript and Python, the logins are in the memory of one process, so not for cloud functions. Tokens are encrypted with AES-CCM. **Missing:** introspection, `cnonce`, signed tokens, JSON. |
| [9201](https://www.rfc-editor.org/rfc/rfc9201) | OAuth parameters for ACE | Part | `cnf` in the answer of the authorization server. No `req_cnf` and no `rs_cnf`. |
| [9203](https://www.rfc-editor.org/rfc/rfc9203) | OSCORE profile of ACE | Yes | In `ace`. New rights for an open login too. |
| [9237](https://www.rfc-editor.org/rfc/rfc9237) | Format for rights (AIF) | Yes | In `ace`, for REST methods and for resources that a client creates. |
| [9770](https://www.rfc-editor.org/rfc/rfc9770) | Revoked tokens | Part | A device removes revoked tokens and ends their observations. Full list only, no difference query. |
| [8392](https://www.rfc-editor.org/rfc/rfc8392), [8747](https://www.rfc-editor.org/rfc/rfc8747) | CBOR Web Tokens, and proof of possession | Part | In `ace`, only what the OSCORE profile needs: encrypted tokens with an OSCORE key in `cnf`. No signed tokens, and no general CWT functions. |
| [9202](https://www.rfc-editor.org/rfc/rfc9202) | DTLS profile of ACE | No |  |
| [9431](https://www.rfc-editor.org/rfc/rfc9431) | MQTT profile of ACE | No | For MQTT, not for CoAP. |
| [9430](https://www.rfc-editor.org/rfc/rfc9430) | TLS for the DTLS profile | No |  |
| [9594](https://www.rfc-editor.org/rfc/rfc9594) | Keys for groups | No | Its profile for Group OSCORE is not an RFC yet. |
| [9148](https://www.rfc-editor.org/rfc/rfc9148) | Certificates over CoAP (EST) | No | A client could use `dtls` for it. We have not started. |
| [9908](https://www.rfc-editor.org/rfc/rfc9908) | EST attributes | No |  |
| [9482](https://www.rfc-editor.org/rfc/rfc9482) | CMP over CoAP | No | You can carry CMP messages as a payload. We have not tested it. |
| [9483](https://www.rfc-editor.org/rfc/rfc9483) | Lightweight CMP profile | No |  |
| [9820](https://www.rfc-editor.org/rfc/rfc9820) | EAP over CoAP | No |  |
| [8152](https://www.rfc-editor.org/rfc/rfc8152) | COSE | Names only | RFC 9052 replaces it. The library writes and reads only the COSE messages that OSCORE, EDHOC and `ace` need, and gives you no general COSE functions. |

## Other networks that use CoAP

These RFCs use CoAP for one special system. The library has nothing for them, and we do not plan it. You can send their
messages with it.

| RFC | Subject |
|---|---|
| [7650](https://www.rfc-editor.org/rfc/rfc7650) | Sensor networks joined by a peer-to-peer overlay (RELOAD) |
| [8824](https://www.rfc-editor.org/rfc/rfc8824), [9363](https://www.rfc-editor.org/rfc/rfc9363) | Header compression for long-range radio (SCHC). This one can be useful here, and it is the largest piece of work in this list |
| [9031](https://www.rfc-editor.org/rfc/rfc9031) | Joining a 6TiSCH radio network |
| [9362](https://www.rfc-editor.org/rfc/rfc9362) | Q-Block settings for DDoS signals (DOTS) |
| [9999](https://www.rfc-editor.org/rfc/rfc9999), [10013](https://www.rfc-editor.org/rfc/rfc10013) | Device attestation: message wrappers and measurements |
| [10103](https://www.rfc-editor.org/rfc/rfc10103) | An HTTP interface for supply chain records (SCITT) |

## No code necessary

[9423](https://www.rfc-editor.org/rfc/rfc9423) and [9595](https://www.rfc-editor.org/rfc/rfc9595) define
registries and identifiers. [9039](https://www.rfc-editor.org/rfc/rfc9039) defines names for devices, which you can use as they are.
[9529](https://www.rfc-editor.org/rfc/rfc9529) has example messages for EDHOC, and our tests use them.
[10015](https://www.rfc-editor.org/rfc/rfc10015) removes RSA, finite-field and static Diffie-Hellman key exchange from DTLS 1.2. The
library has none of them.

These have use cases, experience and advice, and no protocol: [7744](https://www.rfc-editor.org/rfc/rfc7744), [8352](https://www.rfc-editor.org/rfc/rfc8352), [8387](https://www.rfc-editor.org/rfc/rfc8387), [8576](https://www.rfc-editor.org/rfc/rfc8576),
[9006](https://www.rfc-editor.org/rfc/rfc9006) and [9178](https://www.rfc-editor.org/rfc/rfc9178). [7390](https://www.rfc-editor.org/rfc/rfc7390) was the experiment for group communication, and RFC 10020 replaces it.

## Order of work

1. Observe, TCP and `proxy` in the gateway.
2. TCP, Q-Block, EDHOC and groups in the TypeScript and Python packages.
3. More EDHOC methods. Keys for groups when the profile for Group OSCORE is an RFC.
4. Raw public keys, and shared keys with DTLS 1.3. Then EST. SCHC if somebody needs it.

Internet drafts wait until they are RFCs. On 2026-12-28 these were the nearest:

| Draft | State | What it gives us |
|---|---|---|
| [ace-key-groupcomm-oscore](https://datatracker.ietf.org/doc/draft-ietf-ace-key-groupcomm-oscore/) | approved, with the RFC Editor | Keys for Group OSCORE: point 3 can start |
| [core-href](https://datatracker.ietf.org/doc/draft-ietf-core-href/) | approved, with the RFC Editor | URIs in CBOR |
| [core-coap-pubsub](https://datatracker.ietf.org/doc/draft-ietf-core-coap-pubsub/) | with the area director | Publish-subscribe |
| [lake-edhoc-psk](https://datatracker.ietf.org/doc/draft-ietf-lake-edhoc-psk/) | publication requested | EDHOC with shared keys |
| [core-oscore-key-update](https://datatracker.ietf.org/doc/draft-ietf-core-oscore-key-update/) | in the working group | A newer way to change OSCORE keys |
