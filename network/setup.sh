#!/usr/bin/env bash
# Five-validator IBFT 2.0 network on one host. Usage: setup.sh BESU_BIN NETDIR [delay]
# With "delay" the nodes dial the ports of network/delay.js instead of each other
set -euo pipefail
B=$1; D=$2; rm -rf "$D"; mkdir -p "$D"
cat > "$D/cfg.json" <<J
{"genesis":{"config":{"chainId":1337,"londonBlock":0,"zeroBaseFee":true,"ibft2":{"blockperiodseconds":2,"epochlength":30000,"requesttimeoutseconds":4}},"nonce":"0x0","timestamp":"0x58ee40ba","gasLimit":"0x1c9c380","difficulty":"0x1","mixHash":"0x63746963616c2062797a616e74696e65206661756c7420746f6c6572616e6365","coinbase":"0x0000000000000000000000000000000000000000","alloc":$(cat "$(dirname "$0")/alloc.json")},"blockchain":{"nodes":{"generate":true,"count":5}}}
J
"$B" operator generate-blockchain-config --config-file="$D/cfg.json" --to="$D/out" --private-key-file-name=key >/dev/null 2>&1
i=0; for k in "$D"/out/keys/*; do i=$((i+1)); mkdir -p "$D/n$i"; cp "$k/key" "$k/key.pub" "$D/n$i/"; done
python3 - "$D" "$([ "${3:-}" = delay ] && echo 30500 || echo 30400)" <<'P'
import json,sys
d=sys.argv[1]; json.dump(["enode://%s@127.0.0.1:%d"%(open(f"{d}/n{i}/key.pub").read().strip()[2:],int(sys.argv[2])+i) for i in range(1,6)],open(d+"/static.json","w"))
P
