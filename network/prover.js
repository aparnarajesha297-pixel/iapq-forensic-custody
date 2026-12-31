// Child process of bench.js: signs and proves one item per message, one at a time.
const snark = require("snarkjs"),
  crypto = require("crypto"),
  { ethers } = require("ethers");
const R = 21888242871839275222246405745257275088548364400416034343698204186575808495617n,
  N = "AuthorizedEvidenceSignatureVerifier";
(async () => {
  const ed = await require("circomlibjs").buildEddsa("bn128"),
    F = ed.babyJub.F,
    k = crypto.createHash("sha256").update("sensor-1").digest(),
    pk = ed.prv2pub(k).map((x) => F.toObject(x).toString());
  const q = [];
  let busy = false;
  const next = async () => {
    if (busy || !q.length) return;
    busy = true;
    const id = q.shift(),
      start = Date.now(),
      h = "0x" + crypto.createHash("sha256").update(crypto.randomBytes(32)).digest("hex"),
      H = BigInt(h),
      sg = ed.signMiMC(k, F.e(H % R));
    const r = await snark.groth16.fullProve(
      {
        hashHi: (H >> 128n).toString(),
        hashLo: (H & ((1n << 128n) - 1n)).toString(),
        sensorPublicKey: pk,
        sensorSignatureR: sg.R8.map((x) => F.toObject(x).toString()),
        sensorSignatureS: sg.S.toString(),
      },
      `build/${N}_js/${N}.wasm`,
      "build/final.zkey",
    );
    const c = JSON.parse("[" + (await snark.groth16.exportSolidityCallData(r.proof, r.publicSignals)) + "]");
    const p = ethers.AbiCoder.defaultAbiCoder().encode(
      ["uint256[2]", "uint256[2][2]", "uint256[2]"],
      c.slice(0, 3),
    );
    process.send({ id, h, p, start, end: Date.now() });
    busy = false;
    next();
  };
  process.on("message", (id) => {
    q.push(id);
    next();
  });
  process.send({ ready: true });
})();
