#!/bin/bash
# Runs on each gateway VM. Secrets stay in /run, which is in memory.
set -euo pipefail

FOLDER=${FOLDER:-/run/coap}

field() { tr -d ' \n' | sed -n "s/.*\"$1\":\"\([^\"]*\)\".*/\1/p"; }

secret() {
  local token
  token=$(curl -sSf -m 10 -H 'Metadata-Flavor: Google' \
    http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token | field access_token)
  # The header comes from stdin, so the token does not show in the process list.
  printf 'Authorization: Bearer %s' "$token" |
    curl -sSf -m 10 -H @- "https://secretmanager.googleapis.com/v1/$1:access" | field data | base64 -d
}

devices() {
  mkdir -p "$FOLDER"
  # The gateway sees the old file or the new file, and never a part of one.
  secret "$DEVICES/versions/latest" >"$FOLDER/new"
  test -s "$FOLDER/new"
  chmod 0444 "$FOLDER/new"
  mv "$FOLDER/new" "$FOLDER/devices.json"
}

run() {
  # Container-Optimized OS refuses incoming packets by default.
  for rule in "udp --dport 5684" "udp --dport 5685" "tcp --dport 9090"; do
    # shellcheck disable=SC2086
    iptables -w -C INPUT -p $rule -j ACCEPT 2>/dev/null || iptables -w -A INPUT -p $rule -j ACCEPT
  done
  # The address of the load balancer can appear on this VM after the gateway starts.
  sysctl -qw net.ipv4.ip_nonlocal_bind=1
  # Space for the datagrams of all devices that come back at the same moment. It also works with less.
  sysctl -qw net.core.rmem_max=4194304 || true
  devices
  COAP_ROUTES=$(secret "$ROUTES")
  COAP_CLUSTER_KEY=$(secret "$CLUSTER")
  export COAP_ROUTES COAP_CLUSTER_KEY
  docker rm -f coap-gateway >/dev/null 2>&1 || true
  exec docker run --rm --name coap-gateway --network host --read-only --cap-drop ALL \
    --security-opt no-new-privileges --log-driver gcplogs \
    -v "$FOLDER:/coap:ro" -e COAP_ROUTES -e COAP_DEVICES_FILE=/coap/devices.json \
    -e COAP_CLUSTER_KEY -e "COAP_CLUSTER_PEERS=$PEERS" -e COAP_CLUSTER_LISTEN=0.0.0.0:5685 \
    -e "COAPS_LISTEN=$LISTEN" -e COAP_ADMIN_LISTEN=0.0.0.0:9090 "$IMAGE"
}

"$1"
