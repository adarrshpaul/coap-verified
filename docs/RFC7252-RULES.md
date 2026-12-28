# The rules of RFC 7252, one by one

Each row is a rule with MUST or MUST NOT from [RFC 7252](https://www.rfc-editor.org/rfc/rfc7252) that a client or server
has to obey, and the test that breaks if we do not. We made this list from the text of the RFC, after the code. It
found three faults that no other check had found: our client, our Q-Block client and OSCORE gave your program a
response with an unknown critical option, and the server accepted the path segments `.` and `..`.

**Open** means that we do not obey the rule, or only in part. A test (`tests/evidence_links.rs`) fails if a name on
this page does not exist.

| Section | Rule | Test |
|---|---|---|
| 3 | Version is 1, other versions are ignored silently | `malformed_con_gets_reset_and_malformed_non_gets_nothing` |
| 3 | Token lengths 9 to 15 are an error | Replaced by RFC 8974 for 9 to 14: `extended_tokens`. 15: `test_rfc8974_token_length_field` |
| 3 | A payload marker without a payload is an error | `test_rfc7252_edge_empty_payload_with_marker_must_fail` |
| 3.1 | Options are in ascending order | `encoder_refuses_what_it_cannot_represent` |
| 3.1 | Delta 15 and length 15 are errors | `test_rfc7252_edge_delta_15_reserved_must_fail`, `test_rfc7252_edge_length_15_reserved_must_fail` |
| 3.2 | Numbers with leading zeros are accepted | `numbers_in_options` |
| 4.1 | An Empty message has 4 bytes | `empty_message_must_be_four_bytes`, `an_empty_message_cannot_be_written_with_content` |
| 4.2 | Acknowledge or reject each Confirmable message | `malformed_con_gets_reset_and_malformed_non_gets_nothing`, `unexpected_responses_and_reserved_codes_get_reset` |
| 4.2 | Never answer an Acknowledgement or a Reset | `a_reset_or_ack_never_causes_an_answer` |
| 4.2 | Retransmission with a timeout that doubles, 4 times | `retransmission_times`, `client_retransmission_times` |
| 4.3 | A bad Non-confirmable message is ignored | `a_bad_non_request_is_dropped`, `a_non_confirmable_request_with_an_unknown_critical_option_gets_no_answer` |
| 4.4 | A message ID is not used again within 247 seconds | Server: `message_ids_are_free_after_the_exchange_lifetime`, `a_busy_server_does_not_use_a_message_id_again_for_one_client`. **Open** above about 265 messages per second to the same peer: the 65,536 numbers are not enough. Our server and client then still see a new message, because its bytes are different |
| 4.4 | An Acknowledgement or Reset must match ID and address | `an_acknowledgement_is_for_the_message_with_its_id`. Your program checks the address for the client |
| 4.5 | A repeated request does not run again | `a_repeated_post_runs_once_and_gets_the_same_answer`, `heavy_loss_never_runs_a_request_twice`, `many_reads_cannot_cause_a_second_run_of_a_command`. **Open** if the table is full of commands. A copy has the same ID and the same bytes. The RFC looks only at the ID, but some small devices start again with the same one: `a_sensor_that_starts_again_loses_no_reading` |
| 4.7 | One request without an answer at a time (NSTART) | `the_client_does_not_flood_the_server` |
| 4.7 | At most 1 byte per second to a silent peer (PROBING_RATE) | **Open**: your program must limit Non-confirmable requests |
| 4.8.1 | No smaller ACK_TIMEOUT | It is a constant: `client_retransmission_times` |
| 5.2.2 | After an empty Acknowledgement, the response is separate | `core_09_and_11_separate_response`, `a_repeated_request_that_still_runs` |
| 5.2.2 | Stop to retransmit after an Acknowledgement or Reset | `core_09_and_11_separate_response`, `core_16_lost_separate_response` |
| 5.2.2 | The client acknowledges a separate response with an Empty message | `separate_responses_are_acknowledged_each_time_and_given_one_time` |
| 5.2.3 | A response can have a different type than its request | `the_client_accepts_each_type_of_response` |
| 5.3.1 | The server returns the token without a change | `core_10_and_12_tokens` |
| 5.3.2 | A response must match the token, and the ID if piggybacked | `client_gives_up_and_ignores_false_responses`, `a_response_needs_a_token_that_is_in_use` |
| 5.4.1 | Unknown elective options are ignored, critical ones give 4.02 | `option_rules` |
| 5.4.1 | The client refuses a response with an unknown critical option | `the_client_refuses_a_response_with_an_unknown_critical_option`, `an_unknown_critical_option_inside_a_response_is_refused`, `the_client_refuses_an_unknown_critical_option` |
| 5.4.3 | A bad length makes an option unknown | `option_rules`, `option_lengths_are_those_of_the_rfcs` |
| 5.4.5 | An extra occurrence makes an option unknown | `repeated_options_cannot_be_used_for_smuggling` |
| 5.5 | Ignore a payload if the code has none | `a_payload_without_a_meaning_is_ignored`, `the_client_ignores_a_payload_without_a_meaning`, `a_payload_without_a_meaning_is_ignored_inside_oscore` |
| 5.7.2, 5.10.2 | No proxy: answer 5.05 | `a_server_is_never_a_proxy` |
| 5.8 | Unknown method: 4.05 | `methods` |
| 5.10.1 | A path segment is never `.` or `..` | `dot_segments_are_refused` |
| 5.10.4 | Accept that is not possible: 4.06 | `core_20_accept` |
| 5.10.8 | If-Match and If-None-Match are obeyed or refused | `option_rules`, `core_23_if_none_match` |
| 8.1 | Group requests are Non-confirmable, errors get no answer | `multicast_needs_encryption_and_a_non_confirmable_request`, `answers_wait_for_a_random_time_and_errors_get_none` |
| 9.1.3.1 | The cipher suite PSK with AES-128-CCM-8 | `data_goes_both_ways_with_every_psk_suite` |
| 9.1.3.2 | Raw public keys | **Open**: the gateway has keys and certificates only |
| 9.1.3.3 | Certificates | [`secure.py`](../tests/interop/secure.py): an unknown CA, a bad name and no certificate are refused. OpenSSL makes the check |

Not in the list:

- Rules for proxies and caches (5.6, 5.7, 5.9.1, 11.2): `proxy` has a cache and forwards requests, tested in [`proxy`](../tests/proxy.rs) and
  [`proxy.py`](../tests/interop/proxy.py). We have not listed those rules one by one here. A proxy between HTTP and CoAP (10) is not included.
- Rules for your handler: GET changes nothing, PUT and DELETE are idempotent, error text is UTF-8, `Max-Age` is 0 if
  a response must not be cached.
- Rules for the text form of URIs (6): the library works with options, not with URI text.
