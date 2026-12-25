# Checklist for a CoAP library that you can check

22 properties that a careful reader asks for. **Yes** means that a test, a proof or an independent program shows it.
**Part** says what is missing. We do not count a property as done because the code looks right.

| # | Property | Status | Evidence, and what is missing |
|---|---|---|---|
| 1 | No sockets and no clock in the core | Yes | The core is `no_std` and gets bytes and the time as arguments. CI builds it for a chip without an operating system (`thumbv6m-none-eabi`) |
| 2 | Replaceable transport and cryptography | Part | Transport: no trait is necessary, you pass the bytes. AES for OSCORE: the `Cipher` trait, `the_cipher_can_be_replaced`. **Missing:** EDHOC and Group OSCORE always use the software from RustCrypto |
| 3 | Separate layers for messages, exchanges and applications | Part | Message format (`codec`), exchanges (`endpoint`, `client`) and applications (`server`, TypeScript and Python apps) are separate. **Missing:** `endpoint` has the message rules and the exchange rules in one module |
| 4 | Safe defaults | Yes | `default_settings_do_not_amplify`, `multicast_needs_encryption_and_a_non_confirmable_request`, `observe_is_off_by_default`. The UDP servers for TypeScript and Python need `insecure` for the open network |
| 5 | No heap, fixed limits | Part | `fixed` is a full UDP server without a heap and with a size that the compiler knows: `the_size_is_a_constant`, `agrees_with_the_server_with_a_heap`. **Missing:** the client, OSCORE, EDHOC and Q-Block use a heap, with limits (`memory_limits`) |
| 6 | Lengths, never text that ends with zero | Yes | Rust slices |
| 7 | Checked sums for option numbers and lengths | Yes | Kani proof `option_numbers_do_not_wrap` |
| 8 | No check of network input that disappears in a release build | Yes | The fuzzers run a second time without debug assertions. The three `debug_assert!` in the library check our own calls, not input |
| 9 | One bad datagram hurts nobody else | Yes | `bad_datagrams_do_not_touch_other_exchanges`, and the `endpoint` fuzzer |
| 10 | Proof that parser and encoder cannot crash | Part | `forbid(unsafe_code)` for all inputs. Kani proofs `datagram_parser` (up to 10 bytes) and `round_trip`. Longer inputs: fuzzing only |
| 11 | Proof of the round trip and of the state machines | Part | Proofs: `round_trip`, `block_values`, `replay_window`. **Missing:** the server and client are tested with random sequences (`every_counter_is_correct_after_every_step`, `the_server_does_the_same_as_a_simple_model`), not proven |
| 12 | Strict static checks | Yes | CI stops at each clippy warning. In the library, `unsafe`, `unwrap`, `expect` and `panic!` do not compile or do not pass clippy. `cargo deny` checks the dependencies |
| 13 | Echo, Request-Tag and fresh tokens (RFC 9175) by default | Yes | `echo_stops_false_addresses`, `blocks_of_two_uploads_never_mix`, `each_message_has_a_fresh_token` |
| 14 | OSCORE that survives a power loss | Yes | `power_loss_never_repeats_a_nonce`, `a_recorded_message_is_refused_after_a_crash`. Your program must save the number that `reserve` returns. A device that cannot save uses `renew`: `a_recorded_request_never_runs_again` |
| 15 | EDHOC with CoAP (RFC 9528, RFC 9668) | Part | The messages of the RFC byte for byte: `the_initiator_makes_the_messages_of_the_rfc`. A session with lakers and aiocoap: [`edhoc.py`](../tests/interop/edhoc.py). **Missing:** all methods except 3, and all cipher suites except 2 |
| 16 | Block1, Block2 and Q-Block with limits | Yes | `an_upload_is_joined_and_bounded`, `transfer_limits_are_exact`. Q-Block with libcoap: [`qblock.py`](../tests/interop/qblock.py) |
| 17 | Groups and Group OSCORE (RFC 10020, RFC 10021) | Part | With aiocoap, over real multicast: [`group.py`](../tests/interop/group.py). **Missing:** key distribution (you give each member the keys; the profile for it is not an RFC yet), other algorithms |
| 18 | DTLS Connection ID (RFC 9146) and Hop-Limit (RFC 8768) | Part | DTLS 1.2 with Mbed TLS: [`cid.py`](../tests/interop/cid.py). Hop-Limit: `hop_limit`. **Missing:** a test of DTLS 1.3 Connection IDs with a program that is not ours |
| 19 | Fuzzing with a second parser | Yes | libcoap reads the same bytes: [`fuzz`](../fuzz). CI fuzzes each pull request, and for longer each night |
| 20 | ETSI plugtests and Wireshark in CI | Part | 46 of 46 tests of the Eclipse Californium checker pass: [`etsi.py`](../tests/interop/etsi.py). They cover our server, not our client. The Wireshark step passes in CI: [`check_tshark.sh`](../scripts/check_tshark.sh) |
| 21 | Bad networks and flat memory | Yes | `memory_limits`; `chaos.py` with our own simulated network, and with Linux `tc netem` in CI ([`netem.sh`](../scripts/netem.sh)) |
| 22 | Each parser branch tested, and a list of the rules | Part | [`coverage.sh`](../scripts/coverage.sh) fails if a parser branch does not go both ways. [The rules of RFC 7252](RFC7252-RULES.md). **Missing:** the same list for the other RFCs, and five open rules |

Nothing on this page replaces a review by an independent expert. There has been none.
