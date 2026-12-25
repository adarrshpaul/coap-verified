// The failure matrix. Each cell names one test or proof, at a fixed commit.
// `node demo/data/check.mjs --network` reads each file again and looks for the name.
//
// proved: a prover checks it in public CI. ci: a test runs in public CI.
// repo: a test exists, but we saw no public CI that runs it. none: we found no test. out: the project does not have this part.

export const readOn = '2026-12-25';

export const projects = [
  { id: 'us', name: 'coap-verified', repo: 'adarrshpaul/coap-verified' },
  { id: 'libcoap', name: 'libcoap', repo: 'obgm/libcoap', commit: '38f561385fce44b81b47bcaeb72b54bd4950bd85' },
  { id: 'zephyr', name: 'Zephyr', repo: 'zephyrproject-rtos/zephyr', commit: 'f285ae545bc1e2abcad517376df7b996c4b074ad' },
  { id: 'gocoap', name: 'go-coap', repo: 'plgd-dev/go-coap', commit: '45f7cab10bd50b74af06720e9c9a1d7782e5540a' },
  { id: 'californium', name: 'Californium', repo: 'eclipse-californium/californium', commit: 'f3be8e9b85d0c5d535bf6199eab7fba3ea1d12ed' },
  { id: 'aiocoap', name: 'aiocoap', repo: 'chrysn/aiocoap', commit: '8a9ff3585b17bd68d1dfd104c120d4c4d11e519c' },
  { id: 'coaplite', name: 'coap-lite', repo: 'martindisch/coap-lite', commit: '5c29d9fb5376b4f2833a7bcf52f116bac8e0fb36' },
  { id: 'lakers', name: 'lakers', repo: 'lake-rs/lakers', commit: '86c5075f4936ba374e370dbaa362f3208c598b1f' },
  { id: 'spark', name: 'CoAP-SPARK', repo: 'mgrojo/coap_spark', commit: '2fa345b8c70d621287b932aee7ea39b3520a5adf' },
];

const CF = 'californium-core/src/test/java/org/eclipse/californium/core/';
const none = (note) => ({ status: 'none', note });
const out = (note) => ({ status: 'out', note });
const at = (status) => (path, test, note) => ({ status, path, test, note });
const ci = at('ci'), repo = at('repo'), proved = at('proved');
const codec = out('Reads and writes messages, keeps no sessions');
const keys = out('Key exchange only');

export const rows = [
  {
    id: 'repeat',
    title: 'A repeated command runs again',
    rule: 'RFC 7252, 4.5',
    why: 'The answer gets lost, so the client sends the same message again. The server must repeat its answer, not the action.',
    cells: {
      us: ci('tests/network_scenarios.rs', 'heavy_loss_never_runs_a_request_twice', 'Open: with a full table, the oldest entries are forgotten'),
      libcoap: ci('tests/test_session.c', 't_async_repeat_request', 'For requests that are answered later'),
      zephyr: none('Tests repeated answers in the client, not repeated requests in the server'),
      gocoap: ci('udp/client/deduplication_test.go', 'TestConnDropsPendingDuplicates'),
      californium: repo(CF + 'test/lockstep/ServerDeduplicationTest.java', 'testServerPiggybackedRespondsToDuplicateRequest'),
      aiocoap: ci('tests/test_noncoap_client.py', 'test_duplicate', 'Checks that both answers are equal'),
      coaplite: codec,
      lakers: keys,
      spark: out('Its README says that there are no retransmissions'),
    },
  },
  {
    id: 'token',
    title: 'A late answer is taken for a new question',
    rule: 'RFC 9175, 4.2',
    why: 'If a token is used again too early, an old answer fits a new request. Encryption at the DTLS layer does not notice it.',
    cells: {
      us: ci('tests/attacks.rs', 'each_message_has_a_fresh_token'),
      libcoap: none(),
      zephyr: ci('tests/net/lib/coap_client/src/main.c', 'test_unmatching_tokens', 'Answers with a wrong token'),
      gocoap: ci('udp/unmatched_response_reset_test.go', 'TestUnmatchedConfirmableResponseIsReset', 'Answers with an unknown token'),
      californium: none(),
      aiocoap: none(),
      coaplite: codec,
      lakers: keys,
      spark: none(),
    },
  },
  {
    id: 'nat',
    title: 'The address of a device changes in a session',
    rule: 'RFC 9146, 6',
    why: 'A router gives a sleeping device a new port. The session must continue, and a forged packet must not move it.',
    cells: {
      us: ci('tests/dtls_certificates.rs', 'a_session_continues_after_the_device_gets_a_new_address'),
      libcoap: ci('tests/test_session.c', 't_session_cid_new_address'),
      zephyr: none(),
      gocoap: ci('dtls/peer_address_change_test.go', 'TestDTLSPeerAddressChangeKeepsBlock1Upload', 'Also in the middle of an upload'),
      californium: repo('californium-tests/californium-integration-tests/src/test/java/org/eclipse/californium/integration/test/SecureNatTest.java', 'testSecureGetWithCID'),
      aiocoap: none(),
      coaplite: codec,
      lakers: keys,
      spark: none(),
    },
  },
  {
    id: 'blocks',
    title: 'Blocks are missing, or two uploads mix',
    rule: 'RFC 7959, 2.5 and RFC 9175, 3',
    why: 'Blocks from two uploads can join into a command that nobody sent.',
    cells: {
      us: ci('tests/attacks.rs', 'blocks_of_two_uploads_never_mix', 'Open: a client without a Request-Tag stays at risk with DTLS'),
      libcoap: ci('tests/test_block.c', 't_block_block1_other_request', 'Uploads to two paths'),
      zephyr: ci('tests/net/lib/coap/src/wellknown.c', 'test_blockwise_interleaved', 'Two downloads at the same time'),
      gocoap: ci('net/blockwise/block2_lifetime_test.go', 'TestBlockWisePostBlock1Block2RequestTagSeparatesTransfers'),
      californium: repo(CF + 'test/lockstep/BlockwiseServerSideTest.java', 'testRandomAccessPUTAttemp', 'An upload that starts in the middle'),
      aiocoap: ci('tests/test_blockwise.py', 'test_sequential', 'Two uploads to one path'),
      coaplite: none('One test of a transfer without faults'),
      lakers: keys,
      spark: out('Its README says that block-wise transfer is not included'),
    },
  },
  {
    id: 'memory',
    title: 'Unfinished uploads fill the memory',
    rule: 'RFC 7959, 7.2',
    why: 'An attacker starts thousands of uploads and never ends them.',
    cells: {
      us: ci('tests/memory_limits.rs', 'attackers_cannot_grow_the_memory', 'Measures the heap in eight floods'),
      libcoap: ci('tests/test_block.c', 't_block1_missing_block_timeout', 'Tests the timeout, not a limit'),
      zephyr: none(),
      gocoap: ci('net/blockwise/blockwise_test.go', 'TestReceivingMessagesCacheConcurrentLimit'),
      californium: repo(CF + 'test/lockstep/BlockwiseServerSideTest.java', 'testPUTFailsWith413IfBodyExceedsMaxBodySize', 'The limit of one upload'),
      aiocoap: none(),
      coaplite: none('It has a setting for the size and forgets old entries'),
      lakers: keys,
      spark: out('No block-wise transfer'),
    },
  },
  {
    id: 'replay',
    title: 'A recorded encrypted message works again',
    rule: 'RFC 8613, 7.4',
    why: 'The attacker cannot read "unlock", but can send it a second time.',
    cells: {
      us: proved('src/proofs.rs', 'replay_window', 'By induction, for any number of messages'),
      libcoap: ci('tests/test_oscore.c', 't_replay_roll_back', 'A forged message does not disturb the window'),
      zephyr: none('It has OSCORE'),
      gocoap: ci('net/oscore/replay_test.go', 'TestReplayWindowSlidingAndAuthentication'),
      californium: repo('cf-oscore/src/test/java/org/eclipse/californium/oscore/OSCoreServerClientTest.java', 'testReplayWindowTooOld'),
      aiocoap: none('It has OSCORE'),
      coaplite: out('No OSCORE'),
      lakers: keys,
      spark: out('No OSCORE'),
    },
  },
  {
    id: 'restart',
    title: 'A power loss repeats a number of the encryption',
    rule: 'RFC 8613, 7.5 and B.1',
    why: 'The counters are in RAM. After a restart, an old message can be accepted, or a key and nonce pair is used two times.',
    cells: {
      us: ci('tests/simulation.rs', 'days_with_crashes_replays_and_torn_writes', 'Your program must save what the library gives it'),
      libcoap: none('It has a setting for appendix B.1.2'),
      zephyr: none(),
      gocoap: ci('net/oscore/context_test.go', 'TestContextReplayWindowRestoredAfterRestart'),
      californium: repo('cf-oscore/src/test/java/org/eclipse/californium/oscore/OSCoreServerClientTest.java', 'testRestartReplay', 'Restart of a client'),
      aiocoap: none(),
      coaplite: out('No OSCORE'),
      lakers: keys,
      spark: out('No OSCORE'),
    },
  },
  {
    id: 'edhoc',
    title: 'A damaged key exchange leaves two different keys',
    rule: 'RFC 9528, 5',
    why: 'Both sides must end the exchange if a message was changed on the way.',
    cells: {
      us: ci('tests/edhoc.rs', 'one_changed_bit_ends_the_exchange', 'Only method 3 with cipher suite 2'),
      libcoap: out('No EDHOC'),
      zephyr: none('EDHOC comes from a separate module'),
      gocoap: out('No EDHOC'),
      californium: out('No EDHOC in this repository'),
      aiocoap: ci('tests/test_edhoc.py', 'test_critical_ead1', 'Refuses unknown critical data'),
      coaplite: out('No EDHOC'),
      lakers: ci('lib/src/lib.rs', 'test_sigsig_tampered_message_3_is_rejected', 'Lean proofs cover parts of its shared code'),
      spark: out('No EDHOC'),
    },
  },
  {
    id: 'options',
    title: 'A malformed option crashes or confuses the parser',
    rule: 'RFC 7252, 3.1',
    why: 'Option numbers are sums. If a sum wraps, a filter and a device read two different messages.',
    cells: {
      us: proved('src/proofs.rs', 'option_numbers_do_not_wrap', 'The whole parser is proved for up to 10 bytes, and fuzzed above'),
      libcoap: ci('tests/test_pdu.c', 't_parse_pdu10', 'Also fuzzed in OSS-Fuzz'),
      zephyr: ci('tests/net/lib/coap/src/main.c', 'test_parse_option_ext_overflow'),
      gocoap: ci('message/options_test.go', 'TestUnmarshalIllegalLengthOptions', 'Also has fuzz targets'),
      californium: repo(CF + 'network/serialization/DataParserTest.java', 'testParseMessageDetectsMalformedOption'),
      aiocoap: ci('tests/test_encoding.py', 'test_option_number_beyond_16_bit_rejected'),
      coaplite: repo('src/packet.rs', 'reject_excessive_option_delta'),
      lakers: keys,
      spark: proved('.github/workflows/prove.yml', 'alr gnatprove', 'Its README says silver mode: no run-time errors'),
    },
  },
  {
    id: 'isolation',
    title: 'One damaged packet ends the requests of others',
    rule: 'RFC 7252, 4.2',
    why: 'A parse error is about one datagram. It must not close a socket or cancel a request that is still open.',
    cells: {
      us: ci('tests/attacks.rs', 'bad_datagrams_do_not_touch_other_exchanges'),
      libcoap: none(),
      zephyr: ci('tests/net/lib/coap_client/src/main.c', 'test_malformed_packet_ignored'),
      gocoap: ci('udp/server_test.go', 'TestServerRejectsMalformedConfirmableWithoutTearingDownConnection'),
      californium: none(),
      aiocoap: none('Its tests send short packets, without an open request'),
      coaplite: codec,
      lakers: keys,
      spark: none(),
    },
  },
];
