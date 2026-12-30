# Eight published CoAP faults, and what we do about each

People who maintain other CoAP software found these faults, repaired them and wrote about them in public. Their reports
told us what to test. This page is not a ranking: **four of the eight worked against earlier versions of our own
code**, and [Evidence](EVIDENCE.md) lists every fault that our tests found in it.

We read each source on 2026-12-25. Versions change, so open the link before you decide anything.

## Faults in programs

All four are repaired. If you use one of these projects, update.

| Published fault | Affected, and repaired in | What we do | Check it |
|---|---|---|---|
| **One damaged datagram ends all open requests of a client.** Zephyr, [CVE-2026-107924](https://github.com/zephyrproject-rtos/zephyr/security/advisories/GHSA-86q5-4p6r-2rp2) | 4.0.0 and later; repaired in 4.3.2 and 4.5.0 | We parse a datagram before we look at any request. A parse error changes nothing | `bad_datagrams_do_not_touch_other_exchanges` |
| **A bounds check disappears in release builds**, because it is an `assert()`. libcoap with OSCORE, [CVE-2026-29013](https://www.cve.org/CVERecord?id=CVE-2026-29013) | Before 4.3.5b; [the check is always there in 4.3.5b](https://github.com/obgm/libcoap/blob/v4.3.5b/src/oscore/oscore_cbor.c#L236) | The core forbids `unsafe`, so Rust checks each access in all builds. We also fuzz without debug assertions | `datagram_parser`, `scripts/fuzz.sh` |
| **A text without an end mark is read too far**, in the filter of the resource list. Zephyr, [CVE-2026-18416](https://github.com/zephyrproject-rtos/zephyr/security/advisories/GHSA-m3mv-vvm4-h58g) | 1.8.0 and later; repaired in 4.3.2 and 4.4.2 | Options are slices that know their length. We have such a filter too, in `link` and in the directory `rd`: safe Rust, and fuzzed | `datagram_parser` |
| **A block upload makes the server read a null pointer and stop.** libcoap, [CVE-2024-46304](https://github.com/obgm/libcoap/issues/1509) | 4.3.5-rc2 and earlier, says the CVE record | Safe Rust has no null pointers. A panic would stop a server too, so we send wrong block numbers, sizes and orders | `bad_uploads`, the `endpoint` fuzzer |

Rust alone prevents most of the memory errors here, and any library in safe Rust gets that. It does not prevent the
first fault, or any of the next four.

## Faults that the protocol permits

These are not faults of one project. A program can follow RFC 7252 and still have them.

| Published fault | Source | What we do | Were we affected? | Check it |
|---|---|---|---|---|
| **Blocks of two uploads become one command that nobody sent**, also with DTLS | [IETF draft, section 2.5](https://datatracker.ietf.org/doc/html/draft-ietf-core-attacks-on-coap-07#section-2.5) | Our client sends a Request-Tag, and our server keeps the uploads apart. A client without the tag stays at risk with DTLS. If several servers share a device (`accept_blocks`), your program joins the blocks: compare `upload_key` | **Yes** | `blocks_of_two_uploads_never_mix` |
| **A late answer is taken for the answer to a new question**, with DTLS | [IETF draft, section 2.4](https://datatracker.ietf.org/doc/html/draft-ietf-core-attacks-on-coap-07#section-2.4) | Each message gets a new 64-bit token | **Yes** | `each_message_has_a_fresh_token` |
| **A small request with a false address sends a large answer to a victim** | [RFC 9175, section 2.4](https://www.rfc-editor.org/rfc/rfc9175#section-2.4) | At most 136 bytes until the client proves its address. A long token or long options come on top | **Yes**: 12 bytes sent 1,047 | `no_answer_to_an_unverified_address_is_above_the_limit` |
| **After power loss, encryption uses a number twice** | [RFC 8613, appendix B.1](https://www.rfc-editor.org/rfc/rfc8613#appendix-B.1) | `Context::reserve` gives numbers that you save before use. Your program must really save them | **Yes**: there was no function for this | `power_loss_never_repeats_a_nonce` |

The authors of the IETF draft say that the block attack is unlikely on any given system, and that a repair in the
protocol is still sensible. We agree with both.

## Two reports that are not in the table

- [CVE-2024-31031](https://github.com/obgm/libcoap/issues/1351): our security page named it as an example of option numbers
  that overflow. That was wrong. It is about a function for tokens, and the maintainer calls the report a false
  positive.
- [CVE-2025-34468](https://github.com/obgm/libcoap/pull/1737), a long host name in the proxy code of libcoap, repaired in
  4.3.5a. We had no proxy when we made the table. Now we have one, and it refuses names above 255 bytes:
  `long_host_names_do_no_harm`.

## What this page does not say

- It does not say that our library has no faults. No independent expert has reviewed it.
- A test shows that one attack fails. Only the results marked as proofs in [Evidence](EVIDENCE.md) hold for all inputs, and
  only up to the size named there.
- [The security page](SECURITY.md) lists the attacks that still work.

Is something here wrong or out of date? Please open an issue. We will correct it and name you if you like.
