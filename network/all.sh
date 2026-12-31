#!/usr/bin/env bash
# Every network experiment of the paper. Usage: all.sh BESU_BIN NETDIR   (about 80 minutes)
B=$1; D=$2; N="node network/bench.js"; S="bash network/start.sh $B $D"
rm -f results/network_load.jsonl results/network_open.jsonl results/network_missing.jsonl results/network_failures.log
one(){ for t in 1 2 3; do $N one "$@" && return; echo "failed try $t: $*" >> results/network_failures.log; sleep 20; done; }
node network/proofs.js 150
$S
$N one 5 30 -1 >/dev/null; sed -i '/"rep":-1/d' results/network_load.jsonl
for r in 0 1 2; do
  one 1 15 $r; one 5 50 $r
  for d in every once only; do one 10 80 $r $d; done
  one 20 120 $r; one 40 150 $r
  for d in every once only; do one 80 150 $r $d; done
done
$N attack; $N missing 3
for r in 0 1 2; do for q in 0.25 0.5 0.75; do $N open $q 120 $r || echo "failed open $q $r" >> results/network_failures.log; sleep 5; done; done
pkill -9 -f p2p-port=30405; sleep 3; $N fault v1,v2,v3,v4 one_down
for ms in 50 100; do $S $ms; $N one 5 30 -1 every $ms >/dev/null; sed -i '/"rep":-1/d' results/network_load.jsonl
  for r in 0 1 2; do one 1 15 $r every $ms; one 10 80 $r every $ms; one 40 150 $r every $ms; done; done
pkill -f p2p-port=3040; pkill -f network/delay.js; echo DONE
