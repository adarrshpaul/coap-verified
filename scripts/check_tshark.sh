#!/bin/sh
# Wireshark's own CoAP dissector must accept every message that this crate wrote: single
# messages, and full sessions between our client and our server.
set -eu
cd "$(dirname "$0")/.."
cargo test --quiet --test pcap_trace
expected=$(cat target/coap-verified.pcap.count)
# No pipe after tshark: a tshark error must stop this script and stay visible.
# The capture goes in through a pipe, because some systems (Ubuntu in CI) do not let
# tshark open files in this folder.
count() {
    lines=$(cat target/coap-verified.pcap | tshark -r - -Y "$1")
    printf '%s' "$lines" | grep -c '' || true
}
messages=$(count coap)
bad=$(count "coap && (_ws.malformed || coap.option_length_bad || coap.invalid_option_number)")
echo "tshark: $messages of $expected CoAP messages, $bad with an error"
[ "$messages" = "$expected" ] && [ "$bad" = 0 ]
