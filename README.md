# IAPQ

Code and results for the paper "Accountable Admission of Industrial Sensor Evidence Using Zero-Knowledge Proofs and Quorum Voting on a Permissioned Blockchain".

A sensor signs the SHA-256 hash of its evidence. A Groth16 proof of that signature is checked by a smart contract, and an item is admitted after four of five validators approve it. An item without a decision at its deadline can be closed and proposed again. A separate offline study scores synthetic custody records; it is not connected to the contract.

This is a research prototype. All custody data is synthetic. Do not use it with real evidence or real funds.

## Folders

| Folder | Content |
|---|---|
| `contracts/` | Registry contract, verifier interface and generated verifier; `alternatives/` holds two designs used only for comparison |
| `circuits/` | EdDSA-MiMC signature circuit; the hash is passed as two 128-bit halves |
| `test/` | Tests with real proofs: 30 honest items, cases T1-T11 and the gas of three designs |
| `comparison_256bit/` | Cost of passing the hash as 256 public bits against two field elements |
| `network/` | Five-validator Besu IBFT 2.0 network: closed load, sustained load with proving, network delay, missing votes, node failure and forged item |
| `riskengine/` | Data generator, 20-run evaluation with baselines and ablation, figures |
| `results/` | Output files reported in the paper; `earlier_session/` holds the two-nodes-down and stalled-node records from an earlier version |

The scripts write to `results/`. Keep a copy of that folder if you want to compare your run with ours.

## 1. Contract and circuit

Needs Node.js 22 and openssl. Hardhat downloads the Solidity 0.8.19 compiler on the first run.

    npm install --legacy-peer-deps
    npm run setup
    npm test

`npm run setup` makes a local test setup with a single contributor. It is not safe for deployment. It also replaces `contracts/Groth16Verifier.sol` and creates the proving key, which is not stored in this repository.

## 2. Comparison with 256 public bits

Run after step 1.

    npm run setup:256
    npm run test:256

The verifier with 256 public bits is larger than the 24,576-byte contract limit, so this test switches the limit off.

## 3. Risk engine

Needs Python 3.12.

    python3.12 -m venv .venv && source .venv/bin/activate
    pip install -r requirements.txt
    python riskengine/evaluate.py results
    python riskengine/checks.py results
    mkdir -p figures && python riskengine/figures.py results figures

With these package versions, `summary.csv` and `per_seed.csv` came out identical to the files in `results/`.

## 4. Five-validator network

Needs Besu 24.12.0 and Java 21, on Linux. Run after step 1.

    B=/path/to/besu-24.12.0/bin/besu; D=$PWD/netdata
    node network/alloc.js
    bash network/all.sh $B $D        # every experiment, about 80 minutes

Single experiments, after `bash network/start.sh $B $D [DELAY_MS]`:

    node network/proofs.js 150
    node network/bench.js one 80 150 0 once      # 80 items in progress; design every, once or only
    node network/bench.js open 0.5 120 0         # random arrivals, 0.5 items/s for 120 s, proofs made during the run
    node network/bench.js missing 3              # late, missing and disagreeing votes
    node network/bench.js attack
    node network/bench.js fault v1,v2,v3,v4 one_down     # after stopping node 5

Load results are appended to the `.jsonl` files in `results/`. The test with two nodes stopped was run by hand. The account keys in `network/common.js` are public lab keys; never use them elsewhere.

## Expected differences

Gas values and verifier sizes change slightly with each new setup. Proof times and network times depend on the machine. The paper used a virtual machine with a 2-core Xeon at 2.30 GHz and 7 GB of memory, with all five nodes on that one host.

## Not included

The MQTT and IPFS pipeline, recording of custody transfers, the scoring service, a multi-signature administrator and a public trusted setup are not implemented.
