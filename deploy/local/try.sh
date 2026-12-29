#!/bin/sh
# Starts the function and the gateway on this computer, with a new random device key.
# The function uses the published npm package. Needs Rust, Node 20 or later and coap-client (libcoap 4.3.5 or later).
set -eu
cd "$(dirname "$0")/../.."
missing=
need() { command -v "$1" > /dev/null || missing="$missing
  $1: $2"; }
need cargo https://rustup.rs
need npm 'https://nodejs.org, version 20 or later'
need openssl https://openssl-library.org
need coap-client 'libcoap 4.3.5 or later with OpenSSL, https://libcoap.net'
# An older one cannot read a key in hex: it sends a wrong key and gets no answer.
! coap-client -h 2>&1 | grep -qE ' v4\.([0-2]\.|3\.[0-4]([^0-9]|$))' || missing="$missing
  coap-client: this one is older than libcoap 4.3.5"
[ -z "$missing" ] || { echo "Install these first:$missing" >&2; exit 1; }
version=$(sed -n 's|.*coap-gateway:\([0-9][0-9.]*\)".*|\1|p' deploy/aws/common.tf)
mkdir -p target/try
cp deploy/function/app.mjs target/try/
(cd target/try && { [ -f package.json ] || npm init -y > /dev/null; } &&
  npm install --silent --no-audit --no-fund "coap-verified@$version")
cargo build --release -p coap-gateway

key=$(openssl rand -hex 16)
COAP_TOKEN=$(openssl rand -hex 24)
export COAP_TOKEN
port=${PORT:-8787}
node --input-type=module -e "
  import { createServer } from 'node:http';
  import { createApp } from './target/try/app.mjs';
  createServer(createApp(process.env.COAP_TOKEN).node).listen($port, '127.0.0.1');
" &
function=$!
trap 'kill $function 2>/dev/null' EXIT INT TERM
cat <<EOF

Send a request from another terminal:

  coap-client -m get -u sensor-1 -k 0x$key coaps://127.0.0.1/me
  coap-client -m post -u sensor-1 -k 0x$key -e 21.5 coaps://127.0.0.1/telemetry

Health and metrics: http://127.0.0.1:9090/metrics     Stop: Ctrl+C

EOF
COAP_TARGET="http://127.0.0.1:$port/" COAPS_LISTEN=127.0.0.1:5684 \
  COAP_DEVICES="{\"sensor-1\":\"$key\"}" target/release/coap-gateway
