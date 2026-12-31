#!/usr/bin/env bash
# Usage: start.sh BESU_BIN NETDIR [DELAY_MS]   Fresh five-node network, with a fixed one-way delay between nodes if given.
B=$1; D=$2; MS=${3:-0}; H=$(cd "$(dirname "$0")" && pwd)
pkill -f p2p-port=3040; pkill -f network/delay.js; sleep 3
bash "$H/setup.sh" "$B" "$D" $([ "$MS" != 0 ] && echo delay)
[ "$MS" != 0 ] && { setsid nohup node "$H/delay.js" "$MS" >/dev/null 2>&1 & }
for i in 1 2 3 4 5; do setsid nohup bash "$H/node.sh" "$B" "$D" $i >/dev/null 2>&1 & done
sleep 60
