#!/usr/bin/env bash
# Usage: node.sh BESU_BIN NETDIR INDEX
B=$1; D=$2; i=$3; cp "$D/static.json" "$D/n$i/static-nodes.json"
BESU_OPTS="-Xmx640m" exec "$B" --data-path="$D/n$i" --genesis-file="$D/out/genesis.json" --rpc-http-enabled --rpc-http-port=$((8600+i)) --rpc-http-api=ETH,NET,IBFT,WEB3,TXPOOL --host-allowlist="*" --p2p-host=127.0.0.1 --p2p-port=$((30400+i)) --discovery-enabled=false --min-gas-price=0 --profile=ENTERPRISE --logging=WARN > "$D/n$i.log" 2>&1
