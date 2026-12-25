# RFC coverage

Checked on 2026-12-24 against the [RFC Editor index](https://www.rfc-editor.org/rfc-index.xml) and the
[IANA CoRE Parameters](https://www.iana.org/assignments/core-parameters/) registries.

- **Yes**: the library does it, and a test in this repository checks it.
- **Part**: the text says what is missing.
- **Names only**: the numbers are in our tables and you can send the messages. The library does not apply the rules.
- **No**: you must write it, or use a different library.

"Yes" is about the parts of an RFC that a client or server needs. It is not a certificate of conformance.

## Core protocol

| RFC | Subject | Status | Notes |
|---|---|---|---|
| [7252](https://www.rfc-editor.org/rfc/rfc7252) | CoAP | Part | Client and server. No proxy. DTLS is in the gateway. [The rules one by one](RFC7252-RULES.md). |
| [7641](https://www.rfc-editor.org/rfc/rfc7641) | Observe | Part | Rust client and server; UDP servers in TypeScript and Python. In cloud functions with OSCORE (`SecureApp`), if you have a way to the device, such as a WebSocket. Not through the gateway. |
| [7959](https://www.rfc-editor.org/rfc/rfc7959) | Block-wise transfer | Yes | Uploads and downloads, client and server. |
| [7967](https://www.rfc-editor.org/rfc/rfc7967) | No-Response | Yes | Server. A client can add the option, but still waits for its timeout. |
| [8132](https://www.rfc-editor.org/rfc/rfc8132) | FETCH, PATCH, iPATCH | Yes | Your handler applies the patch. |
| [8323](https://www.rfc-editor.org/rfc/rfc8323) | TCP, TLS, WebSockets | Part | TCP client and server in Rust, tested with aiocoap and libcoap. For TLS you supply the stream, and we have not tested one. WebSocket: only the server, which also answers a request that arrives before the CSM message. |
| [8516](https://www.rfc-editor.org/rfc/rfc8516) | 4.29 Too Many Requests | Names only | The client does not wait and try again. |
| [8768](https://www.rfc-editor.org/rfc/rfc8768) | Hop-Limit | Part | `proxy` applies the rules to a request that you forward. The library has no proxy. |
| [8974](https://www.rfc-editor.org/rfc/rfc8974) | Extended tokens | Part | Tokens of 0 to 65,804 bytes on all transports. No stateless client. |
| [9175](https://www.rfc-editor.org/rfc/rfc9175) | Echo, Request-Tag | Part | Echo and Request-Tag in client and server. A new token for each message. On by default in the UDP servers and the gateway. |
| [9177](https://www.rfc-editor.org/rfc/rfc9177) | Q-Block | Part | Rust client and server, tested with libcoap. Not in TypeScript, Python or the gateway. |
| [9876](https://www.rfc-editor.org/rfc/rfc9876) | Content-Format registry | Yes | A test compares our table with the IANA registry. |
| [10020](https://www.rfc-editor.org/rfc/rfc10020) | Group communication | Part | Rust. Multicast requests, random delay, no error answers. No group discovery and no observation of a group. |

## Discovery, mapping and data formats

| RFC | Subject | Status | Notes |
|---|---|---|---|
| [6690](https://www.rfc-editor.org/rfc/rfc6690) | Link Format | Yes | `link` reads, writes and filters lists in Rust. TypeScript and Python write `/.well-known/core`, without a filter. |
| [8075](https://www.rfc-editor.org/rfc/rfc8075) | HTTP to CoAP mapping | Part | `http` translates status codes, methods and media types. It has no HTTP server and no address mapping. The gateway does not use it: it carries CoAP messages in HTTP. |
| [8710](https://www.rfc-editor.org/rfc/rfc8710) | Multipart | Names only | |
| [8790](https://www.rfc-editor.org/rfc/rfc8790) | FETCH and PATCH with SenML | Names only | |
| [9176](https://www.rfc-editor.org/rfc/rfc9176) | Resource Directory | No | |
| [9254](https://www.rfc-editor.org/rfc/rfc9254) | YANG in CBOR | Names only | |
| [9290](https://www.rfc-editor.org/rfc/rfc9290) | Problem details | Names only | |
| [9953](https://www.rfc-editor.org/rfc/rfc9953) | DNS over CoAP | No | |

## Security

| RFC | Subject | Status | Notes |
|---|---|---|---|
| [8613](https://www.rfc-editor.org/rfc/rfc8613) | OSCORE | Part | Rust. Gives the same bytes as vectors 4 to 8 of Appendix C; works with aiocoap and libcoap. Uploads in blocks in TypeScript and Python (`SecureApp`). No key update (Appendix B.2). Safe after power loss (B.1). No independent review. |
| [9146](https://www.rfc-editor.org/rfc/rfc9146) | DTLS Connection ID | Yes | In the gateway, DTLS 1.2, tested with Mbed TLS. |
| [9528](https://www.rfc-editor.org/rfc/rfc9528) | EDHOC | Part | Rust. Method 3 with cipher suite 2 only. Gives the messages of the RFC 9529 example; works with lakers. No independent review. |
| [9668](https://www.rfc-editor.org/rfc/rfc9668) | EDHOC with OSCORE | Part | The combined request (option 21), tested with aiocoap. |
| [9952](https://www.rfc-editor.org/rfc/rfc9952) | ALPN for CoAP over DTLS | No | |
| [10021](https://www.rfc-editor.org/rfc/rfc10021) | Group OSCORE | Part | Rust. Group and pairwise mode with ES256, tested with aiocoap. No key distribution. No independent review. |

## Access control and certificates

None of these is implemented: [9148](https://www.rfc-editor.org/rfc/rfc9148) and
[9908](https://www.rfc-editor.org/rfc/rfc9908) (EST), [9200](https://www.rfc-editor.org/rfc/rfc9200),
[9201](https://www.rfc-editor.org/rfc/rfc9201), [9202](https://www.rfc-editor.org/rfc/rfc9202),
[9203](https://www.rfc-editor.org/rfc/rfc9203), [9237](https://www.rfc-editor.org/rfc/rfc9237),
[9430](https://www.rfc-editor.org/rfc/rfc9430), [9594](https://www.rfc-editor.org/rfc/rfc9594) and
[9770](https://www.rfc-editor.org/rfc/rfc9770) (ACE), [9482](https://www.rfc-editor.org/rfc/rfc9482) (CMP),
[9820](https://www.rfc-editor.org/rfc/rfc9820) (EAP).

## No code necessary

[9423](https://www.rfc-editor.org/rfc/rfc9423) and [9595](https://www.rfc-editor.org/rfc/rfc9595) define
registries and identifiers.

## Order of work

1. OSCORE in the TypeScript and Python packages, and a client for both.
2. Observe in the gateway.
3. EDHOC and Group OSCORE in the TypeScript and Python packages, and key distribution for groups.
4. Resource Directory, DTLS 1.3, CoAP over TCP in the gateway.

Internet drafts, such as publish-subscribe, wait until they are RFCs.
