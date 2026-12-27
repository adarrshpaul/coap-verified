// The clauses of eight RFCs, each with the test that breaks if we do not obey it.
//
// status: tested, fuzzed, checked (by the Kani model checker), part, deferred.
// A clause with several kinds of evidence has the strongest one here, and `tests` names them all.
// `node demo/data/check.mjs` fails if a test does not exist. The build adds the commit of each test.

const clause = (id, rule, status, tests, note, fuzz) => ({ id, rule, status, tests, note, fuzz });
const A = 'tests/attacks.rs', O = 'tests/oscore.rs', E = 'tests/edhoc.rs', G = 'tests/group.rs', K = 'src/proofs.rs';
const V = 'src/edhoc_vectors.rs', P = 'tests/precise_rules.rs', S = 'tests/server_rules.rs', C = 'tests/observe_and_client.rs';

export const groups = [
  {
    rfc: 7252, title: 'CoAP',
    clauses: [
      clause('3', 'A datagram that is cut off or has a wrong version is an error, never a crash', 'checked', [[K, 'datagram_parser'], [S, 'malformed_con_gets_reset_and_malformed_non_gets_nothing']], 'Proved up to 10 bytes, fuzzed above', 'parse_vs_libcoap'),
      clause('3.1', 'The sum of option numbers cannot wrap', 'checked', [[K, 'option_numbers_do_not_wrap'], ['tests/parser_regressions.rs', 'option_number_overflow_is_an_error']], '', 'parse_vs_libcoap'),
      clause('3.2', 'Each number in an option survives writing and reading', 'checked', [[K, 'uint_round_trip']], 'All 32-bit numbers', 'codec'),
      clause('4.1', 'An empty message has exactly 4 bytes', 'tested', [['tests/parser_regressions.rs', 'empty_message_must_be_four_bytes']]),
      clause('4.2', 'Four retransmissions, and the timeout doubles', 'tested', [[P, 'client_retransmission_times'], ['src/endpoint_audit.rs', 'retransmission_times']]),
      clause('4.4', 'A message ID is not used again for 247 seconds', 'part', [['tests/network_scenarios.rs', 'message_ids_are_free_after_the_exchange_lifetime']], 'Not above about 265 messages per second to one peer: there are only 65,536 numbers'),
      clause('4.5', 'A repeated request does not run again', 'part', [['tests/network_scenarios.rs', 'heavy_loss_never_runs_a_request_twice'], ['tests/fixed.rs', 'a_repeated_post_runs_once_and_gets_the_same_answer']], 'With a full table, the oldest entries are forgotten', 'endpoint'),
      clause('4.7', 'One open request to a server at a time (NSTART)', 'tested', [[A, 'the_client_does_not_flood_the_server']]),
      clause('4.7', 'At most 1 byte per second to a silent peer (PROBING_RATE)', 'deferred', [], 'Your program must limit Non-confirmable requests'),
      clause('5.3.2', 'A response must match the token, and the message ID if it is piggybacked', 'fuzzed', [[P, 'a_response_needs_a_token_that_is_in_use'], [C, 'client_gives_up_and_ignores_false_responses']], '', 'client'),
      clause('5.4.1', 'An unknown critical option gives 4.02, and a client refuses such a response', 'tested', [[S, 'option_rules'], [P, 'the_client_refuses_a_response_with_an_unknown_critical_option']]),
      clause('5.5', 'A payload is ignored if the code has none', 'tested', [[S, 'a_payload_without_a_meaning_is_ignored'], [P, 'the_client_ignores_a_payload_without_a_meaning']]),
      clause('5.10.1', 'A path segment is never "." or ".."', 'tested', [[P, 'dot_segments_are_refused']]),
      clause('9.1.3.2', 'Raw public keys in DTLS', 'deferred', [], 'Shared keys and certificates only'),
    ],
  },
  {
    rfc: 8613, title: 'OSCORE',
    clauses: [
      clause('3.2.1', 'Keys and nonces are those of the RFC', 'tested', [[O, 'request_vectors_c4_c5_c6'], [O, 'response_vectors_c7_c8']], 'Test vectors 4 to 8 of appendix C'),
      clause('4.1', 'Path and query are inside the encryption, and options added outside are ignored', 'fuzzed', [[A, 'a_proxy_cannot_add_options_to_an_encrypted_request'], [O, 'a_proxy_cannot_change_the_request']], '', 'oscore'),
      clause('4.1.3.3', 'Proxy-Uri is split, so that a proxy sees the server and not the path', 'tested', [[O, 'a_proxy_sees_the_server_but_not_the_path']]),
      clause('4.1.3.5', 'Observe must be inside and outside', 'tested', [[O, 'an_observation_needs_the_option_inside_and_outside']]),
      clause('7.2.1', 'Sending stops at the last sequence number', 'tested', [[O, 'limits']]),
      clause('7.4', 'A sequence number is accepted one time at most', 'checked', [[K, 'replay_window'], [O, 'replay_window_accepts_reordering_one_time']], 'By induction, for any number of messages', 'oscore'),
      clause('7.5', 'After a crash, no nonce is used again and no old message is accepted', 'fuzzed', [[A, 'power_loss_never_repeats_a_nonce'], ['tests/simulation.rs', 'days_with_crashes_replays_and_torn_writes']], 'Your program must save the state before it sends', 'oscore'),
      clause('B.2', 'New keys after each restart, for devices without storage', 'fuzzed', [['tests/renew.rs', 'any_history'], ['tests/renew.rs', 'a_recorded_request_never_runs_again']], '', 'renew'),
      clause('11', 'OSCORE through HTTP', 'deferred', []),
    ],
  },
  {
    rfc: 9175, title: 'Echo, Request-Tag and tokens',
    clauses: [
      clause('2.3', 'A client answers an Echo challenge, and a server can ask for one', 'tested', [[C, 'client_answers_the_echo_challenge'], [C, 'echo_stops_false_addresses']], 'A cloud function never asks itself, the gateway in front of it does'),
      clause('2.4', 'A small answer until the client proves its address', 'fuzzed', [[A, 'no_answer_to_an_unverified_address_is_above_the_limit']], '136 bytes. Long tokens and options of your handler come on top', 'endpoint'),
      clause('3.3', 'Uploads with different Request-Tags never mix', 'fuzzed', [[A, 'blocks_of_two_uploads_never_mix']], '', 'endpoint'),
      clause('3.8', 'Blocks of two responses never mix (ETag)', 'fuzzed', [[A, 'blocks_of_two_responses_never_mix']], '', 'client'),
      clause('4.2', 'A token is never used for a second request', 'tested', [[A, 'each_message_has_a_fresh_token']]),
    ],
  },
  {
    rfc: 9528, title: 'EDHOC',
    clauses: [
      clause('3.2', 'Method 3 (static Diffie-Hellman on both sides)', 'tested', [[V, 'the_initiator_makes_the_messages_of_the_rfc'], [V, 'the_responder_makes_the_messages_of_the_rfc']], 'The bytes of the RFC 9529 example'),
      clause('3.2', 'Methods 0, 1 and 2 (signatures)', 'deferred', []),
      clause('3.6', 'Cipher suite 2', 'tested', [[V, 'the_initiator_makes_the_messages_of_the_rfc']]),
      clause('3.6', 'All other cipher suites', 'deferred', []),
      clause('3.8', 'Unknown critical authorization data ends the exchange', 'fuzzed', [[E, 'authorization_data_that_is_not_critical_is_ignored']], '', 'edhoc'),
      clause('5', 'One changed bit ends the exchange', 'fuzzed', [[E, 'one_changed_bit_ends_the_exchange'], [V, 'invalid_messages_of_the_rfc']], '', 'edhoc'),
      clause('9.1', 'Each exchange has other keys, and a replay gives none', 'tested', [[E, 'each_exchange_has_other_keys_and_a_replay_gives_none']]),
      clause('9.7', 'Many open exchanges do not lock out other devices', 'tested', [[E, 'waiting_exchanges_are_limited_and_nobody_can_block_them']]),
    ],
  },
  {
    rfc: 9668, title: 'EDHOC with OSCORE',
    clauses: [
      clause('3.2.1', 'The client joins message 3 and its first OSCORE request', 'tested', [[E, 'a_combined_request_needs_all_parts']], 'Also tested with aiocoap in CI'),
      clause('3.3.1', 'The server refuses a combined request without all its parts', 'fuzzed', [[E, 'a_combined_request_needs_all_parts']], '', 'edhoc'),
      clause('3.2.2', 'Combined request in blocks', 'deferred', []),
      clause('6', 'Discovery with link attributes', 'deferred', []),
    ],
  },
  {
    rfc: 10020, title: 'Group communication',
    clauses: [
      clause('2.2.3', 'Discovery of groups', 'deferred', []),
      clause('3.1.2', 'No error answers to a group request', 'tested', [[G, 'answers_wait_for_a_random_time_and_errors_get_none'], [G, 'encrypted_errors_to_a_group_request_are_not_sent']]),
      clause('3.6', 'Answers wait for a random time (Leisure)', 'tested', [[G, 'answers_wait_for_a_random_time_and_errors_get_none']]),
      clause('3.7', 'Observation of a group', 'deferred', []),
      clause('5', 'A group request needs encryption and is Non-confirmable', 'tested', [[G, 'multicast_needs_encryption_and_a_non_confirmable_request']]),
      clause('6.3', 'Multicast does not amplify', 'tested', [[G, 'multicast_does_not_amplify']]),
    ],
  },
  {
    rfc: 10021, title: 'Group OSCORE',
    clauses: [
      clause('3.1', 'The signature covers the bytes that the RFC names', 'tested', [[G, 'the_signature_covers_the_bytes_of_the_rfc']], 'ES256 only'),
      clause('5.3', 'A replayed group request is refused', 'fuzzed', [[G, 'replays_are_refused']], '', 'group'),
      clause('7', 'Group mode: one changed bit is refused', 'fuzzed', [[G, 'one_changed_bit_is_refused_in_both_modes'], [G, 'a_member_cannot_speak_for_a_different_member']], '', 'group'),
      clause('8', 'Pairwise mode: only one member can read it', 'tested', [[G, 'a_private_request_stays_private']]),
      clause('9', 'After a restart, a member proves with Echo that its request is new', 'tested', [[G, 'after_a_restart_a_member_must_prove_that_its_request_is_new']]),
      clause('12', 'Group Manager, which gives out the keys', 'deferred', []),
    ],
  },
  {
    rfc: 7959, title: 'Block-wise transfer',
    clauses: [
      clause('2.2', 'Each Block value survives writing and reading', 'checked', [[K, 'block_values']], 'All values', 'codec'),
      clause('2.5', 'A missing block does not damage the body', 'fuzzed', [['tests/network_scenarios.rs', 'a_skipped_block_does_not_damage_the_body'], ['tests/network_scenarios.rs', 'bad_uploads']], '', 'endpoint'),
      clause('7.2', 'Unfinished uploads have a common limit for their bytes', 'fuzzed', [['tests/network_scenarios.rs', 'uploads_share_one_byte_limit'], ['tests/memory_limits.rs', 'attackers_cannot_grow_the_memory']], '', 'endpoint'),
    ],
  },
];

// What works without memory between two packets, and what needs a server that remembers.
export const readiness = [
  { part: 'Read and check a datagram', edge: 'Yes', state: 'No state needed', path: 'src/codec.rs' },
  { part: 'Find the device in a packet, without a key', edge: 'Yes', state: 'A hint only: the server still checks the encryption', path: 'src/route.rs' },
  { part: 'Answer one request', edge: 'Yes', state: 'server::accept keeps nothing between two calls', path: 'src/server.rs' },
  { part: 'Do not run a repeated command', edge: 'No', state: 'The gateway, a Durable Object, or the shared store of SecureApp', path: 'tests/cluster.rs' },
  { part: 'Uploads in blocks', edge: 'No', state: 'The same three places', path: 'tests/cluster.rs' },
  { part: 'OSCORE', edge: 'No', state: 'A store that compares before it writes. We tested emulators of DynamoDB, Azure Tables and Firestore', path: 'tests/cluster.rs' },
  { part: 'DTLS', edge: 'No', state: 'The gateway, or your own UDP server. Workers cannot do it', path: 'gateway/src/dtls.rs' },
  { part: 'UDP into a Cloudflare Worker', edge: 'Beta', state: 'Tested in the local runtime only. It needs a paid Spectrum plan, and messages stay under 1,200 bytes', path: 'tests/interop/worker_udp.py' },
  { part: 'Send first to a quiet device', edge: 'No', state: 'Over UDP, a Worker cannot. Over a WebSocket it can', path: 'tests/interop/worker_sockets.mjs' },
];
