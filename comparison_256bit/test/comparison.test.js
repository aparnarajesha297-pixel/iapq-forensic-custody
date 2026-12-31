const { expect } = require("chai");
const { ethers } = require("hardhat");
const snark = require("snarkjs");
const cr = require("crypto");
const R = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const E1 = ethers.parseEther("1");
const co = ethers.AbiCoder.defaultAbiCoder();
let ed, F;
const med = (a) => [...a].sort((x, y) => x - y)[a.length >> 1];
const sha = (s) => "0x" + cr.createHash("sha256").update(s).digest("hex");
async function prove(kind, h, key) {
  const H = BigInt(h);
  const pk = ed.prv2pub(key).map((x) => F.toObject(x));
  const sg = ed.signMiMC(key, F.e(H % R));
  const i = {
    sensorPublicKey: pk.map(String),
    sensorSignatureR: sg.R8.map((x) => F.toObject(x).toString()),
    sensorSignatureS: sg.S.toString(),
  };
  if (kind == "Bits") i.expectedHashBits = [...Array(256)].map((_, j) => ((H >> BigInt(j)) & 1n).toString());
  else {
    i.hashHi = (H >> 128n).toString();
    i.hashLo = (H & ((1n << 128n) - 1n)).toString();
  }
  const t = performance.now();
  const { proof, publicSignals } = await snark.groth16.fullProve(
    i,
    `build/${kind}_js/${kind}.wasm`,
    `build/${kind}.zkey`,
  );
  const ms = performance.now() - t;
  const c = JSON.parse("[" + (await snark.groth16.exportSolidityCallData(proof, publicSignals)) + "]");
  return { bytes: co.encode(["uint[2]", "uint[2][2]", "uint[2]"], c.slice(0, 3)), pub: c[3], pk, ms };
}
describe("cost of passing the hash: 256 public bits against two field elements", () => {
  let s;
  const good = cr.createHash("sha256").update("sensor").digest(),
    evil = cr.createHash("sha256").update("attacker").digest();
  before(async () => {
    ed = await require("circomlibjs").buildEddsa("bn128");
    F = ed.babyJub.F;
    s = await ethers.getSigners();
  });
  for (const kind of ["Bits", "Limbs"])
    it(kind == "Bits" ? "256 public bits" : "two field elements", async () => {
      const v = await (await ethers.getContractFactory("V" + kind)).deploy();
      const r = await (
        await ethers.getContractFactory("RegistryV2")
      ).deploy(await v.getAddress(), kind == "Limbs");
      await r.grantRole(await r.INVESTIGATOR_ROLE(), s[3].address);
      for (let i = 4; i < 9; i++) {
        await r.grantValidatorRole(s[i].address);
        await r.connect(s[i]).stakeAsValidator({ value: E1 });
      }
      const sid = sha("sensor-1");
      const pk = ed.prv2pub(good).map((x) => F.toObject(x));
      await r.registerSensor(sid, pk[0], pk[1]);
      let n = 0;
      const run = async (h, p, ass = [true, true, true, true]) => {
        const id = sha(kind + n++);
        const rc = await (
          await r.connect(s[3]).proposeEvidence(id, h, sid, ethers.keccak256(p.bytes), { value: E1 })
        ).wait();
        const pid = ethers.solidityPackedKeccak256(["bytes32", "uint256"], [id, rc.blockNumber]);
        const g = [];
        for (let i = 0; i < ass.length; i++)
          g.push(
            Number(
              (await (await r.connect(s[4 + i]).submitValidatorVote(pid, ass[i], p.bytes)).wait()).gasUsed,
            ),
          );
        return { q: await r.proposals(pid), g, pg: Number(rc.gasUsed), pid };
      };
      const pr = [],
        vg = [],
        pg = [],
        ms = [];
      for (let k = 0; k < 30; k++) {
        const h = sha("evidence" + k);
        const p = await prove(kind, h, good);
        const o = await run(h, p);
        expect(o.q.approvalCount).to.equal(4n);
        vg.push(...o.g);
        pg.push(o.pg);
        ms.push(p.ms);
      }
      console.log(
        `   30 honest items accepted; propose gas ${med(pg)}; vote gas median ${med(vg)} [${Math.min(...vg)}, ${Math.max(...vg)}]; prove ms median ${med(ms).toFixed(0)} [${Math.min(...ms).toFixed(0)}, ${Math.max(...ms).toFixed(0)}]`,
      );
      const file = "../results/comparison_256bit.json";
      const all = require("fs").existsSync(file) ? JSON.parse(require("fs").readFileSync(file)) : {};
      all[kind] = { items: 30, votes: vg.length, propose_gas: pg, vote_gas: vg, prove_ms: ms };
      all[kind].verifier_bytes =
        (require("hardhat").artifacts.readArtifactSync("V" + kind).deployedBytecode.length - 2) / 2;
      require("fs").writeFileSync(file, JSON.stringify(all));
      const F5 = [false, false, false, false, false];
      const a1 = await run(sha("x"), await prove(kind, sha("x"), evil), F5);
      expect(a1.q.approvalCount).to.equal(0n);
      const a2 = await run(sha("y"), await prove(kind, sha("z"), good), F5);
      expect(a2.q.approvalCount).to.equal(0n);
      const p = await prove(kind, sha("w"), good);
      const b = await r.validatorStakes(s[8].address);
      const a3 = await run(sha("w"), p, [true, true, true, false]);
      expect(a3.q.approvalCount).to.equal(3n);
      const st = await r.validatorStakes(s[7].address);
      expect(st).to.equal((E1 * 9n) / 10n);
      await r.connect(s[8]).submitValidatorVote(a3.pid, true, p.bytes);
      expect((await r.proposals(a3.pid)).approvalCount).to.equal(4n);
      const id = sha(kind + "junk");
      const rc = await (
        await r.connect(s[3]).proposeEvidence(id, sha("w"), sid, ethers.keccak256(p.bytes), { value: E1 })
      ).wait();
      const pid = ethers.solidityPackedKeccak256(["bytes32", "uint256"], [id, rc.blockNumber]);
      await expect(
        r.connect(s[4]).submitValidatorVote(pid, false, "0x" + "00".repeat(256)),
      ).to.be.revertedWith("wrong proof");
      await expect(
        r.connect(s[3]).proposeEvidence(sha(kind + "u"), sha("w"), sha("nope"), sha("p"), { value: E1 }),
      ).to.be.revertedWith("unknown sensor");
      console.log(
        "   rejected: unregistered key, signature reused on other evidence, junk proof, unknown sensor; dishonest vote slashed 10%",
      );
    });
});
