#!/usr/bin/env bash
# LAB SETUP ONLY. Run after `npm run setup`, which creates build/pot14.ptau.
set -euo pipefail
cd "$(dirname "$0")/.."; S="npx snarkjs"; D=comparison_256bit; mkdir -p $D/build
for N in Bits Limbs; do
  npx circom2 $D/$N.circom --r1cs --wasm --sym -o $D/build
  $S groth16 setup $D/build/$N.r1cs build/pot14.ptau $D/build/$N.z0
  $S zkey contribute $D/build/$N.z0 $D/build/$N.zkey --name=lab -e="$(openssl rand -hex 32)"
  $S zkey export solidityverifier $D/build/$N.zkey $D/contracts/V$N.sol
  sed -i.bak "s/contract Groth16Verifier/contract V$N/" $D/contracts/V$N.sol && rm $D/contracts/V$N.sol.bak
done
