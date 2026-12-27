#!/bin/sh
# Builds a server with each library and measures them: tests/servers/build.sh [ROUNDS] [OUT]
# `compare_server PORT 1000000` is our server with a higher limit of remembered requests.
# Needs a C compiler, cmake, git and Go. All versions are fixed. Close other programs first.
set -eu
cd "$(dirname "$0")/../.."
bin=target/servers
mkdir -p "$bin"
coap=$(scripts/libcoap.sh)
cc -O2 -pthread tests/servers/load.c -o "$bin/load"
cc -O2 -I"$coap/include" tests/servers/libcoap.c "$coap/lib/libcoap-3.a" -o "$bin/libcoap"
# "tidy" writes go.sum. Go checks each download against its public checksum database.
rm -rf "$bin/go"
cp -R tests/servers/go-coap "$bin/go"
(cd "$bin/go" && go mod tidy && go build -o ../go-coap .)
cargo build --release --example compare_server
ours=target/release/examples/compare_server
python3 tests/servers/run.py --rounds "${1:-3}" --load "$bin/load" --out "${2:-$bin/result.md}" \
    "coap-verified=$ours PORT" \
    "libcoap 4.3.5b=$bin/libcoap PORT" \
    "go-coap 3.10.0, one core=GOMAXPROCS=1 $bin/go-coap PORT" \
    "go-coap 3.10.0=$bin/go-coap PORT" \
    "no CoAP, one fixed answer=$bin/load PORT"
