#!/bin/sh
# Builds each reader and compares them: tests/libraries/build.sh [PACKETS] [OUT]
# Needs a C compiler, cmake, git, Go and `pip install aiocoap==0.4.18`. All versions are fixed.
set -eu
cd "$(dirname "$0")/../.."
bin=$PWD/target/libraries
mkdir -p "$bin"
coap=$(scripts/libcoap.sh)
cc -O2 -Ifuzz/oracle -I"$coap/include" tests/libraries/libcoap.c "$coap/lib/libcoap-3.a" -o "$bin/libcoap"
# "tidy" writes go.sum. Go checks each download against its public checksum database.
rm -rf "$bin/go"
cp -R tests/libraries/go-coap "$bin/go"
(cd "$bin/go" && go mod tidy && go build -o ../go-coap .)
cargo build --release --example parse_lines
ours=target/release/examples/parse_lines
python3 tests/libraries/run.py --packets "${1:-100000}" --out "${2:-$bin/result.md}" \
    "coap-verified=$ours coap-verified" "coap-lite 0.13.3=$ours coap-lite" "libcoap 4.3.5b=$bin/libcoap" \
    "go-coap 3.10.0=$bin/go-coap" "aiocoap 0.4.18=python3 tests/libraries/aiocoap_lines.py"
