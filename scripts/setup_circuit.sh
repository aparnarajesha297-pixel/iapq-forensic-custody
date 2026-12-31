#!/usr/bin/env bash
# LAB SETUP ONLY: one local contribution. A deployment must use a public ceremony and a multi-party Phase 2.
set -euo pipefail
N=AuthorizedEvidenceSignatureVerifier; S="npx snarkjs"; mkdir -p build
npx circom2 circuits/$N.circom --r1cs --wasm --sym -o build
[ -f build/pot14.ptau ] || { $S powersoftau new bn128 14 build/p0.ptau; $S powersoftau contribute build/p0.ptau build/p1.ptau --name=lab -e="$(openssl rand -hex 32)"; $S powersoftau prepare phase2 build/p1.ptau build/pot14.ptau; }
$S groth16 setup build/$N.r1cs build/pot14.ptau build/z0.zkey
$S zkey contribute build/z0.zkey build/final.zkey --name=lab -e="$(openssl rand -hex 32)"
$S zkey export solidityverifier build/final.zkey contracts/Groth16Verifier.sol
$S zkey export verificationkey build/final.zkey build/verification_key.json
