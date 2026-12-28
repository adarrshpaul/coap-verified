# Security: ten areas, with the evidence for each

We attacked our own code in ten areas. Each row says what an attacker tries, what happens, and which test shows
it. "Fixed" means that the attack worked before 2026-12-24. The list of areas follows
[draft-ietf-core-attacks-on-coap-07](https://datatracker.ietf.org/doc/draft-ietf-core-attacks-on-coap/) ("IETF"
below), RFC 9175 and published faults of other CoAP libraries.

The CVE numbers name published faults of other projects. Their reports taught us what to test; read each report for the
versions that it affects and that repair it. [Eight of them, with links and versions](KNOWN-FAULTS.md).

This page is not a certificate. **No independent expert has reviewed this library.**

| | Meaning |
|---|---|
| Holds | A test, a fuzzer or a proof tries the attack and it fails. |
| Fixed | The attack worked. Now it fails, and a test keeps it so. |
| Open | We do not protect you. Read what to do. |

## 1. Messages that break the parser

| Attack | Result | Evidence |
|---|---|---|
| Option numbers or lengths that overflow | Holds | Kani proof `option_numbers_do_not_wrap`; fuzzing with libcoap as the reference |
| Reads past the end (as in CVE-2026-18416, CVE-2026-29013) | Holds | `forbid(unsafe_code)`, so Rust checks each access, also in release builds. Kani proof `datagram_parser`. `scripts/fuzz.sh` runs a second time without debug assertions |

## 2. One bad datagram that hurts others

| Attack | Result | Evidence |
|---|---|---|
| Damaged or empty datagrams end the requests of other peers (as in CVE-2026-107924) | Holds | `bad_datagrams_do_not_touch_other_exchanges`; the `endpoint` fuzzer keeps the request of a quiet peer open during each attack |
| One peer starts so many slow requests that others get no service | **Fixed** | `one_peer_cannot_take_all_places_for_slow_requests` |

## 3. Uploads in blocks

| Attack | Result | Evidence |
|---|---|---|
| Blocks of two uploads are mixed into a body that the client never sent, also with DTLS (IETF 2.5) | **Fixed** for our client: it sends a Request-Tag. Other clients must send one too: a server cannot see that a block was held back | `blocks_of_two_uploads_never_mix` |
| Parts of two responses are mixed (IETF 2.6) | Holds: the ETag must match | `blocks_of_two_responses_never_mix` |
| One peer uses all upload space | **Fixed** | `one_peer_cannot_block_the_uploads_of_others` |
| False addresses use all upload space | **Fixed**: they get half at most | `false_addresses_cannot_take_all_upload_space` |
| Block size 7, wrong lengths, missing blocks | Holds | `bad_uploads`, `a_skipped_block_does_not_damage_the_body` |
| An attacker holds back a block and delivers it into the next upload, with `SecureApp` | **Fixed**, also for clients without a Request-Tag: a block with a lower OSCORE number than the start of the upload is refused | `secure-state.test.mjs`, `test_secure.py` |

## 4. False sender addresses (amplification)

| Attack | Result | Evidence |
|---|---|---|
| A request of 12 bytes sends 1,047 bytes to a victim | **Fixed**: 136 bytes at most, the number from RFC 9175 section 2.4 | `no_answer_to_an_unverified_address_is_above_the_limit`; the `endpoint` fuzzer checks each message |
| An observation sends data to a victim | **Fixed**: it needs a proof of the address | `a_false_address_cannot_observe` |
| A first DTLS message sends a larger answer to a victim | Holds: with DTLS 1.2 the answer is smaller, and with DTLS 1.3 it has at most three times the bytes that came, as RFC 9147 says | `a_false_address_gets_a_small_answer_and_no_session`, `a_false_address_gets_at_most_three_times_the_bytes` |

Limits: a token or options from your handler that are long come on top of the 136 bytes. A slow handler answers with a
message that is repeated up to 4 times if nobody confirms it. The stateless functions (`server::accept`, Lambda, Workers) have no UDP address, so this does not apply.

## 5. An old answer for a new question

| Attack | Result | Evidence |
|---|---|---|
| A late response is accepted for a different message (IETF 2.4) | **Fixed**: each message has a new 64-bit token | `each_message_has_a_fresh_token` |
| A forged answer to a request that still waits for its turn | **Fixed**: it has no token until the client sends it | `nobody_can_answer_a_request_that_waits_for_its_turn` |

The tokens count up from a random start. Give `Client::new` a random number from the operating system.

## 6. Encryption

| Attack | Result | Evidence |
|---|---|---|
| Replay a recorded message | Holds, for any number of messages | Kani proof `replay_window` |
| Replay it after the server lost power | **Fixed**: the first client must send a fresh value (RFC 8613 Appendix B.1.2) | `a_recorded_message_is_refused_after_a_crash` |
| A sequence number is used two times after power loss | **Fixed**: `Context::reserve` (Appendix B.1.1). After `restore`, sending fails until you reserve | `power_loss_never_repeats_a_nonce`, 200 crashes |
| A proxy adds a path or query outside the encryption | Holds: they are ignored | `a_proxy_cannot_add_options_to_an_encrypted_request` |
| Change one bit | Holds, for each bit | `each_changed_bit_is_refused` |
| A member of a group speaks for a different member | Holds in both modes | `a_member_cannot_speak_for_a_different_member` |
| An attacker sends damaged EDHOC messages | Holds | `one_changed_bit_ends_the_exchange`; the `edhoc` fuzzer |
| An attacker moves a DTLS session to a different address | Holds: only a new and correct record moves it, and large answers wait for a proof of the address | [`cid.py`](../tests/interop/cid.py) |
| One device ends the DTLS sessions of others, or takes the address of a different device | **Fixed** | `one_device_cannot_end_the_sessions_of_others`, `a_device_cannot_take_the_address_of_another_device` |
| A device that you removed finishes a handshake that it started before | **Fixed** | `a_removed_device_cannot_finish_its_handshake` |
| A flood of first DTLS messages with false addresses stops all new devices | **Fixed**: the server remembers nothing before the device returns its cookie, and a cookie ends after two minutes at most. Only a hello in pieces for a server with certificates uses a place, until a new one needs it | `a_flood_of_first_hellos_does_not_stop_a_new_device`, `a_flood_of_hellos_with_certificates_stops_nobody`, [`plant.py`](../tests/interop/plant.py) |
| A flood of hellos with a false cookie: each one was up to 5 times the work of a hello without one | **Fixed**: the server checks the cookie first, so a false one is less work than none | `a_false_cookie_is_not_more_work_than_no_cookie` |
| Each false hello makes a server with a certificate load its private key, 9 of 10 parts of the work | **Fixed**: it loads the key only after a correct cookie | `a_hello_without_a_cookie_does_not_load_the_key` |
| All devices connect at the same moment, for example after a power cut, and end the handshakes of each other | **Fixed** | `more_devices_than_places_all_connect`, `plant.py` |
| One network (IPv4 address or IPv6 /64) returns the cookie from 1,000 ports and never ends a handshake | **Fixed**: the network with the most handshakes gives a place to one with fewer | `one_address_cannot_take_all_places_for_handshakes`, `one_client_cannot_take_all_places_for_handshakes` |
| Datagrams with the false address of a plant use the rate limit of all its sensors | **Fixed**: each device pays for its own datagrams, also at the other gateways of a cluster after the first answer | `strangers_cannot_use_the_rate_of_a_device`, `plant.py` |
| DTLS: wrong keys, false certificates, replay | Holds | [`secure.py`](../tests/interop/secure.py), [`dtls.rs`](../gateway/src/dtls.rs), [`dtls_certificates.py`](../tests/interop/dtls_certificates.py) |

Fixed keys stay in use until you change them. EDHOC (`edhoc`) makes new keys for each session. The library does not read lists of withdrawn certificates:
use certificates that end soon, or refuse the device in `authorize`. Your
program must really save what `reserve` returns before it sends.

## 7. Full memory

| Attack | Result | Evidence |
|---|---|---|
| Eight floods, up to 40,000 peers | Holds: the heap stays under 29 MiB and does not grow | `memory_limits.rs` |
| False addresses fill the table, so that a repeated command of a real client runs again | **Fixed**: they get half at most and are forgotten first | `a_flood_from_false_addresses_cannot_cause_a_second_run` |
| One busy client does the same | **Fixed**: above a quarter of the table, it loses its own oldest requests | `a_busy_client_cannot_cause_a_second_run_for_others` |
| One stolen key with many sessions takes the places for uploads, large answers, remembered commands, slow requests or observations | **Fixed**: `Endpoint::set_owner` says which peers are one client. The gateway, `serveUdp`, `serveDtls`, `serve_udp` and `serve_dtls` use it | `one_stolen_key_cannot_stop_the_uploads_of_others`, `one_stolen_key_cannot_end_the_large_answers_of_others`, `one_stolen_key_cannot_make_the_server_forget_the_commands_of_others`, `one_stolen_key_cannot_take_all_places_for_requests_and_observations`, `plant.py` |
| One stolen key opens sessions until the gateway has no memory | **Fixed** in the AWS and Azure modules: 2,000 sessions with 1 GB. Each needs about 95 KB, so set `COAP_MAX_SESSIONS` for your machine | measured |
| Many devices download large files through the gateway: 1.7 GB of memory for 1,000 devices and 1 MB, and no time for others | **Fixed**: the function runs one time for each download, equal files are in memory one time, and all files together have 64 MB. One client can keep 4 open, the others in its network share a quarter of the memory, and all together can keep 10,000. After 4 minutes without a request, a download ends | `large_answers_use_limited_memory_and_one_call`, `a_download_stays_until_its_last_block`, `clients_of_one_network_never_get_blocks_of_each_other`, `an_old_download_gives_its_memory_back` |
| Strangers without a key send pieces of large messages in handshakes that never end: 1.2 MB of memory for each handshake | **Fixed**: all messages of one handshake can have 32 KB, with its certificates | `a_handshake_cannot_reserve_much_memory`, `plant.py` |
| Many registrations at the same time pass the limit for observers | **Fixed** | `registrations_at_the_same_time_cannot_pass_the_limit` |
| Many open EDHOC exchanges lock out all others | **Fixed**: a new exchange ends the oldest one | `waiting_exchanges_are_limited_and_nobody_can_block_them` |
| A server asks our client for a proof without end | **Fixed**: 4 times at most | `endless_challenges_end` |
| Our client floods a server | **Fixed**: one request without an answer at a time (NSTART, RFC 7252 section 4.7) | `the_client_does_not_flood_the_server` |

Open: with a full table, the server forgets the oldest finished requests, first those that only read (GET, FETCH). Many proven
clients together can fill it with commands in 247 seconds. Then a repeated POST can run again. No attack is necessary: the table
has 10,000 places, which is 40 commands each second (`Config::max_exchanges`). The gateway has 100,000, for 400 commands each
second, and a full table needs about 150 MB. For more, use more gateways. The gateway counts an IPv6 network (/64) as one address.
There is no PROBING_RATE limit. An observer that is gone is removed when the next notification fails.

## 8. Blocked messages and false certainty

| Attack | Result | Evidence |
|---|---|---|
| The attacker lets the acknowledgement through and blocks the command | Holds: an acknowledgement is not a result, you get `TimedOut` | `an_acknowledgement_is_not_success` |
| The attacker blocks the notifications of an alarm (IETF 2.3) | **Fixed**: `ClientEvent::Stale` when the value is older than its Max-Age | `blocked_notifications_become_a_stale_event` |

Open: `TimedOut` means **unknown**, not "did not happen". Read the state again. An attacker can delay a command
(IETF 2.2): use an Echo value or a time in the command if a late "unlock" is dangerous. The size of messages can show
which command it is; there is no padding.

## 9. Proxies

| Attack | Result | Evidence |
|---|---|---|
| Use a server to reach internal hosts (SSRF) | Holds: a server is never a proxy. `Proxy-Uri` and `Proxy-Scheme` get 5.05. The gateway calls only the URLs in its settings | `a_server_is_never_a_proxy` |
| Use the proxy (`proxy`) to reach internal hosts | Your program decides for each request. `internal_addresses` tests the function that finds loopback, private and link-local addresses, and [`examples/proxy.rs`](../examples/proxy.rs) uses it. A proxy without that check reaches everything | `internal_addresses` |
| Ask the proxy in TypeScript or Python for names with a slow DNS server, so that nobody else gets a lookup | **Fixed** for one client: it has two lookups at a time, and the others do not wait for its queue. An IPv6 network (/64) is one client. Many real addresses together can still fill the threads: 32 in Python, and 4 in Node without `UV_THREADPOOL_SIZE`. Limit the names with a firewall or a DNS server of your own | `the_proxy_names_the_network_of_the_client`, and `slow names` in the network tests of both packages |
| The same with false sender addresses | **Fixed** in `proxy`: two names at a time for all clients without an address proof, then 4.01 with an Echo option | `false_addresses_cannot_start_many_name_lookups`, `lookups_that_the_program_drops_do_not_block_names` |
| Endless loops between proxies | Holds: Hop-Limit | `a_loop_ends_and_names_the_proxies` |
| Read the encrypted answer for another client from the cache | Holds: the proxy does not store encrypted messages | `encrypted_requests_pass_and_are_not_stored` |
| Observe with many different Hop-Limits, so that the proxy forgets observations | **Fixed**: all of them end | `observations_with_different_hop_limits_all_end` |
| Make a stored answer larger with each 2.03 | **Fixed**: the limit of the cache counts here too | `a_renewed_response_obeys_the_limit` |
| A response has a critical option that our client does not know | **Fixed**: the client refuses it | `the_client_refuses_a_response_with_an_unknown_critical_option` |
| A path with `..` reaches files outside a folder | **Fixed**: 4.00 | `dot_segments_are_refused` |
| A proxy adds or removes the Observe option of an encrypted request | Holds: it must be inside and outside | `an_observation_needs_the_option_inside_and_outside` |
| Two copies of an option that a proxy and a server read differently | Holds: 4.02 for critical options | `repeated_options_cannot_be_used_for_smuggling` |

A path segment can contain `/` or a zero byte. If your handler uses a segment as a file name, check it first.

## 10. Who may do what

| Attack | Result | Evidence |
|---|---|---|
| A known device uses a resource that is not for it | **Fixed**: the `authorize` hook in TypeScript and Python runs before each handler. Without a clear yes the answer is 4.03 | `test_app.py`, `security.test.mjs` |
| Read the list of all resources | **Fixed**: `authorize` applies to `/.well-known/core` too, or use `discovery: false` | same tests |
| A server without encryption is open to the network by accident | **Fixed**: `serveUdp` and `serve_udp` need `insecure` for an address that is not loopback. The gateway needs `COAP_LISTEN` | same tests |

Open: without `authorize`, everybody who can reach the app can use all routes, and the list of resources is public.
Rust has no hook: check in your handler, or use access tokens (`ace`):

| Attack | Result | Evidence |
|---|---|---|
| A false or changed token, or one for another device | Holds: the token is encrypted with the key of this device | `wrong_tokens` |
| Use an old or revoked token, or keep an observation after its end | **Fixed**: a revoked token could work again if the device remembered more than 1,000 | `an_old_token_ends_everything`, `revoked_tokens`, `a_token_that_is_on_the_list_for_a_long_time_stays_refused` |
| Send a recorded login again, to end the login of the real client | Holds: the old login stays until the new one proves the key | `a_repeated_login_does_not_end_the_real_one` |
| Register a device under the name of another one in the directory (`rd`) | Holds, if your program gives a real owner, for example the key of the device | `section_7_5_the_first_owner_keeps_the_name_until_the_end` |

A device needs the correct time to see that a token is old. The device key is a shared secret: a device that is opened by
an attacker gives it away, so each device has its own.

## Run the attacks

```bash
cargo test --features oscore --test attacks
```

Found a hole? Open an issue that says only that you found one, without the details, and we will agree on a private way.

## Several servers for one device

This area is newer than the ten above.

| Attack | Result | Evidence |
|---|---|---|
| A false or old message on the port between gateways | Holds: each has an HMAC and a time, and is refused after 30 seconds. Within that time, a copy only repeats a DTLS record, which DTLS refuses | `gateway/src/cluster.rs`, `cluster.py` |
| A copied "hello" from another machine, to get the traffic of a gateway | Repaired: it worked for up to 30 seconds. Now only addresses from `COAP_CLUSTER_PEERS` count, and a live gateway cannot change its address. **Open**: a machine in the same network that can send with the address of a listed gateway. Let only the gateways reach this port, as our modules do | `gateway/src/cluster.rs` |
| Somebody inside the network reads that port | **Open**: the frames are signed, not encrypted. They hold DTLS records, so only addresses and Connection IDs are visible. Sessions that move are encrypted | |
| A copy of a moved session, to use its encryption numbers two times | Holds: a session is for one gateway, that gateway takes it one time, and the old one stops using it. Whoever has `COAP_CLUSTER_KEY` can read a session, so treat it like the device keys | `gateway/src/handover.rs`, `gateway/src/cluster.rs`, `cluster.py update` watches all numbers |
| A false key ID or Connection ID, to reach another server or to make many objects | Holds: it is only a hint, the server checks the encryption, and the Worker asks for the device first | `src/route.rs`, `workers-udp.test.mjs` |
| Two functions get the same command, or use the same encryption number | Holds with a store that compares before it writes | `tests/cluster.rs` |
| Somebody deletes or restores the records of the OSCORE store | **Open**: old commands become valid again. Give only the function access to the table, make no backups. A renamed deployment gets new keys | [`module.tftest.hcl`](../deploy/aws/tests/module.tftest.hcl), the run "a new table has new keys" |

## Limits and missing settings

We found these with load tests, and by comparing the open connections of a server with what it remembers.

| Fault | Result | Evidence |
|---|---|---|
| A function starts without its secret, and then everyone can call it over HTTP | **Fixed**: it does not start | `security.test.mjs`, `test_network.py` |
| `revoke` after the keys of a device are deleted does nothing, and says nothing | **Fixed**: it is an error. Revoke first, then delete the keys | `secure-state.test.mjs` |
| One source with slow requests takes all places of the gateway | **Fixed**: a quarter at most. **Open**: somebody with many addresses, if you use `COAP_LISTEN` without encryption | `one_source_cannot_take_all_places` |
| Many reads fill the table, so that a repeated command runs again | **Fixed**: a GET or FETCH is forgotten before any command | `many_reads_cannot_cause_a_second_run_of_a_command`, `a_read_of_any_client_goes_before_a_command` |
| The store of `SecureApp` fails for a moment, and each device that asked then gets no answer for 4 minutes | **Fixed**: 5.00 at once, and the next request works | `network.test.mjs`, `test_network.py` |
| A sensor that starts again uses the same message ID as before. The server takes the next reading for a copy, answers 2.04, and your program never sees it | **Fixed**: a copy also has the same bytes. **Open**: the same value again, with the same ID and token in 247 seconds, is a copy for each server. So a device must begin with a random ID (RFC 7252 section 4.4) | `a_sensor_that_starts_again_loses_no_reading` |
| A server with more than 265 messages each second to all clients uses an ID again too early, and a client ignores a notification | **Fixed**: each client has its own numbers, and it cannot guess those of others | `a_busy_server_does_not_use_a_message_id_again_for_one_client` |
| One computer proves 10,000 addresses, and for 5 minutes the server remembers no other proof | **Fixed**: the client with the most addresses loses its oldest one. `Endpoint::set_owner` says which addresses are one client. **Open**: somebody with more networks than places, for example an IPv6 /48. Then a device must prove its address again before each large answer | `many_proofs_of_one_computer_do_not_hide_those_of_others`, `many_proofs_of_an_attacker_do_not_end_those_of_others` |
| Many new clients with large answers: the next ones get 4.08 after their command ran | **Fixed**: the oldest answer goes, not the newest | `many_new_clients_each_get_their_large_answer` |
| A client with a valid key observes and goes away, again and again, and the memory grows (`RenewApp`, `TokenApp`) | **Fixed** | `network.test.mjs`, `test_network.py` |

## Known faults in dependencies

`cargo deny` compares all dependencies with the RustSec list in CI. The first run found
[RUSTSEC-2026-0387](https://rustsec.org/advisories/RUSTSEC-2026-0387) in the arithmetic below `p256`: its time could depend
on secret values. EDHOC and Group OSCORE used it. We changed to `p256` 0.14 and did not try to measure an attack.
Our copies of keys are erased from the heap after use, also in DTLS: `freed_memory_has_no_keys` looks for them in each block of memory
that the program gives back. **Open:** copies on the stack, and the inner state of the `hkdf` crate, are not erased.

## Report a fault

If an attacker could use it, please don't put the details in a public issue. Open an issue with the title "Security
contact" and no details, and Adarrsh Paul will give you a private way to send them. For all other faults, open an
issue with the bytes that show it.
