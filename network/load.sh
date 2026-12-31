#!/usr/bin/env bash
# Runs every load level three times. A validator whose chain stops is restarted, the event is logged, and the run is repeated.
B=$1; D=$2; H(){ curl -s -m 5 -X POST -H 'content-type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' 127.0.0.1:860$1 | sed -n 's/.*"result":"\(0x[0-9a-f]*\)".*/\1/p'; }
heal(){ M=0; for i in 1 2 3 4 5; do h=$(( $(H $i) + 0 )); (( h > M )) && M=$h; done
  for i in 1 2 3 4 5; do h=$(( $(H $i) + 0 )); if (( M - h > 5 )); then echo "{\"stalled_node\":$i,\"height\":$h,\"head\":$M,\"during\":\"$1\"}" | tee -a results/network_stalls.jsonl; pkill -9 -f "p2p-port=3040$i"; sleep 2; setsid nohup ./network/node.sh $B $D $i >/dev/null 2>&1 & sleep 40; fi; done; }
heal before
for rep in 0 1 2; do for l in "1 15" "5 50" "10 80" "20 120" "40 150"; do for try in 1 2 3; do node network/bench.js one $l $rep && break; sleep 5; heal "level $l rep $rep try $try"; done; sleep 4; done; done; heal after; echo DONE
