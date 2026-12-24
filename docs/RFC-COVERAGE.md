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
| [7252](https://www.rfc-editor.org/rfc/rfc7252) | CoAP | Part | Client and server. No multicast and no proxy. DTLS is in the gateway. |
| [7641](https://www.rfc-editor.org/rfc/rfc7641) | Observe | Part | Rust client and server; UDP servers in TypeScript and Python. Not through the gateway or in cloud functions. |
| [7959](https://www.rfc-editor.org/rfc/rfc7959) | Block-wise transfer | Yes | Uploads and downloads, client and server. |
| [7967](https://www.rfc-editor.org/rfc/rfc7967) | No-Response | Yes | Server. A client can add the option, but still waits for its timeout. |
| [8132](https://www.rfc-editor.org/rfc/rfc8132) | FETCH, PATCH, iPATCH | Yes | Your handler applies the patch. |
| [8323](https://www.rfc-editor.org/rfc/rfc8323) | TCP, TLS, WebSockets | Part | WebSocket server, and framing for TCP. No TCP connections and no client. |
| [8516](https://www.rfc-editor.org/rfc/rfc8516) | 4.29 Too Many Requests | Names only | The client does not wait and try again. |
| [8768](https://www.rfc-editor.org/rfc/rfc8768) | Hop-Limit | Names only | Only a proxy needs the rules. |
| [8974](https://www.rfc-editor.org/rfc/rfc8974) | Extended tokens | Part | Tokens up to 65,804 bytes on all transports. No stateless client. |
| [9175](https://www.rfc-editor.org/rfc/rfc9175) | Echo, Request-Tag | Part | Echo in client and server. The server separates uploads by Request-Tag; the client does not send it. |
| [9177](https://www.rfc-editor.org/rfc/rfc9177) | Q-Block | Names only | |
| [9876](https://www.rfc-editor.org/rfc/rfc9876) | Content-Format registry | Yes | A test compares our table with the IANA registry. |
| [10020](https://www.rfc-editor.org/rfc/rfc10020) | Group communication | No | Replaces RFC 7390. |

## Discovery, mapping and data formats

| RFC | Subject | Status | Notes |
|---|---|---|---|
| [6690](https://www.rfc-editor.org/rfc/rfc6690) | Link Format | Part | TypeScript and Python write `/.well-known/core`. No parser and no filter. |
| [8075](https://www.rfc-editor.org/rfc/rfc8075) | HTTP to CoAP mapping | No | The gateway carries CoAP messages in HTTP. It does not translate them. |
| [8710](https://www.rfc-editor.org/rfc/rfc8710) | Multipart | Names only | |
| [8790](https://www.rfc-editor.org/rfc/rfc8790) | FETCH and PATCH with SenML | Names only | |
| [9176](https://www.rfc-editor.org/rfc/rfc9176) | Resource Directory | No | |
| [9254](https://www.rfc-editor.org/rfc/rfc9254) | YANG in CBOR | Names only | |
| [9290](https://www.rfc-editor.org/rfc/rfc9290) | Problem details | Names only | |
| [9953](https://www.rfc-editor.org/rfc/rfc9953) | DNS over CoAP | No | |

## Security

| RFC | Subject | Status | Notes |
|---|---|---|---|
| [8613](https://www.rfc-editor.org/rfc/rfc8613) | OSCORE | Part | Rust. Gives the same bytes as vectors 4 to 8 of Appendix C; works with aiocoap and libcoap. No uploads above one datagram, no key update (Appendix B.2), and the server does not recover its replay window by itself (B.1.2). No independent review. |
| [9146](https://www.rfc-editor.org/rfc/rfc9146) | DTLS Connection ID | No | |
| [9528](https://www.rfc-editor.org/rfc/rfc9528) | EDHOC | No | [lakers](https://crates.io/crates/lakers) implements it in Rust. |
| [9668](https://www.rfc-editor.org/rfc/rfc9668) | EDHOC with OSCORE | Names only | |
| [9952](https://www.rfc-editor.org/rfc/rfc9952) | ALPN for CoAP over DTLS | No | |
| [10021](https://www.rfc-editor.org/rfc/rfc10021) | Group OSCORE | No | |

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
2. Observe and Echo in the gateway.
3. EDHOC (9528, 9668), with an existing implementation, so that devices do not need shared keys from the factory.
4. CoAP over TCP, Resource Directory, group communication.

Internet drafts, such as publish-subscribe, wait until they are RFCs.
