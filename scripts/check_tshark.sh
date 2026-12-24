#!/bin/sh
# Wireshark's own CoAP dissector must accept every message that this crate wrote.
set -eu
cd "$(dirname "$0")/.."
cargo test --quiet --test pcap_trace
# No pipe after tshark: a tshark error must stop this script and stay visible.
# The capture goes in through a pipe, because some systems (Ubuntu in CI) do not let
# tshark open files in this folder.
count() {
    lines=$(cat target/coap-verified.pcap | tshark -r - -Y "$1")
    printf '%s' "$lines" | grep -c '' || true
}
messages=$(count coap)
malformed=$(count _ws.malformed)
echo "tshark: $messages CoAP messages, $malformed malformed"
[ "$messages" = 10 ] && [ "$malformed" = 0 ]
