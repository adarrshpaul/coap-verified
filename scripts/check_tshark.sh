#!/bin/sh
# Wireshark's own CoAP dissector must accept every message that this crate wrote.
set -eu
cd "$(dirname "$0")/.."
cargo test --quiet --test pcap_trace
# No pipe after tshark: a tshark error must stop this script and stay visible.
count() {
    lines=$(tshark -r target/coap-verified.pcap -Y "$1")
    printf '%s' "$lines" | grep -c '' || true
}
messages=$(count coap)
malformed=$(count _ws.malformed)
echo "tshark: $messages CoAP messages, $malformed malformed"
[ "$messages" = 10 ] && [ "$malformed" = 0 ]
