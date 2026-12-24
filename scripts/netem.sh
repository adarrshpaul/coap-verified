#!/bin/sh
# Runs tests/interop/chaos.py while the Linux kernel damages the network: scripts/netem.sh PYTHON
# Needs Linux, sudo and iproute2. The new network namespace keeps the real network as it is.
set -eu
python=$(command -v "${1:-python3}")
cd "$(dirname "$0")/.."
# shellcheck disable=SC2016
sudo unshare --net sh -euc '
    ip link set lo up
    # Requests and answers both go through lo, so each one has this chance to be lost.
    tc qdisc add dev lo root netem delay 80ms 40ms distribution normal \
        loss 15% duplicate 5% reorder 20% 50%
    "$1" tests/interop/chaos.py --direct
    tc -s qdisc show dev lo
    # The test means nothing if the kernel did not lose packets.
    tc -s qdisc show dev lo | grep -Eq "dropped [1-9][0-9]+"
' sh "$python"
