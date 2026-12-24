#!/bin/bash
# Runs gateway.sh with fake curl, docker, iptables and sysctl.
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/bin"
cat >"$tmp/bin/curl" <<'F'
#!/bin/bash
url="${*: -1}"
case "$url" in
  */token) echo '{"access_token":"tok.en-1","expires_in":3599,"token_type":"Bearer"}' ;;
  *) [ "$(cat)" = "Authorization: Bearer tok.en-1" ] || exit 22
     [[ -e "$FAIL" ]] && exit 22
     case "$url" in
       *devices/versions/latest:access) v='{"sensor-1":"00ff"}' ;;
       *routes/versions/3:access) v='[{"path":"/","url":"https://x"}]' ;;
       *cluster/versions/1:access) v='00ffcluster' ;;
       *) exit 22 ;;
     esac
     printf '{\n  "name": "n",\n  "payload": {\n    "data": "%s",\n    "dataCrc32c": "1"\n  }\n}\n' "$(printf %s "$v" | base64)" ;;
esac
F
# shellcheck disable=SC2016
printf '#!/bin/bash\n[ "$1" = run ] && printf "%%s\\n" "$@" "ROUTES=$COAP_ROUTES" "KEY=$COAP_CLUSTER_KEY" >"$OUT"; exit 0\n' >"$tmp/bin/docker"
printf '#!/bin/bash\nexit 0\n' | tee "$tmp/bin/iptables" >"$tmp/bin/sysctl"
chmod +x "$tmp/bin/"*
export PATH="$tmp/bin:$PATH" FOLDER="$tmp/run" OUT="$tmp/out" FAIL="$tmp/fail"
export DEVICES=projects/p/secrets/devices ROUTES=projects/p/secrets/routes/versions/3 LISTEN=203.0.113.7:5684 IMAGE=image:1
export CLUSTER=projects/p/secrets/cluster/versions/1 PEERS=10.30.0.2:5685,10.30.0.3:5685
bash "$here/gateway.sh" run
[ "$(cat "$FOLDER/devices.json")" = '{"sensor-1":"00ff"}' ]
grep -qxF 'ROUTES=[{"path":"/","url":"https://x"}]' "$OUT"
grep -qxF 'COAPS_LISTEN=203.0.113.7:5684' "$OUT"
grep -qxF 'KEY=00ffcluster' "$OUT"
grep -qxF 'COAP_CLUSTER_PEERS=10.30.0.2:5685,10.30.0.3:5685' "$OUT"
[ "$(tail -3 "$OUT" | head -1)" = image:1 ]
# A failed read keeps the last good list.
touch "$FAIL"
if bash "$here/gateway.sh" devices 2>/dev/null; then echo "FAIL: error was hidden"; exit 1; fi
[ "$(cat "$FOLDER/devices.json")" = '{"sensor-1":"00ff"}' ]
echo "gateway.sh: passed"
