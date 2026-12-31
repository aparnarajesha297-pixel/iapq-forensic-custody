const { expect } = require("chai");
const { ethers } = require("hardhat");
const snark = require("snarkjs"),
  crypto = require("crypto"),
  fs = require("fs");
const R = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const E1 = ethers.parseEther("1"),
  coder = ethers.AbiCoder.defaultAbiCoder();
const N = "AuthorizedEvidenceSignatureVerifier";
const sha = (s) => "0x" + crypto.createHash("sha256").update(s).digest("hex");
const key = (s) => crypto.createHash("sha256").update(s).digest();
const stat = (a) => {
  const s = [...a].sort((x, y) => x - y),
    m = s.length >> 1;
  return {
    n: s.length,
    median: s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2,
    min: s[0],
    max: s[s.length - 1],
  };
};
describe("ForensicCustodyRegistry with real Groth16 proofs", () => {
  let ed,
    F,
    s,
    reg,
    admin,
    inv,
    V,
    n = 0;
  const good = key("sensor-1"),
    evil = key("attacker"),
    sid = sha("sensor-1");
  const out = {};
  const pub = (k) => ed.prv2pub(k).map((x) => F.toObject(x));
  async function prove(h, k) {
    const H = BigInt(h),
      sg = ed.signMiMC(k, F.e(H % R));
    const t = performance.now();
    const r = await snark.groth16.fullProve(
      {
        hashHi: (H >> 128n).toString(),
        hashLo: (H & ((1n << 128n) - 1n)).toString(),
        sensorPublicKey: pub(k).map(String),
        sensorSignatureR: sg.R8.map((x) => F.toObject(x).toString()),
        sensorSignatureS: sg.S.toString(),
      },
      `build/${N}_js/${N}.wasm`,
      "build/final.zkey",
    );
    const ms = performance.now() - t;
    const c = JSON.parse("[" + (await snark.groth16.exportSolidityCallData(r.proof, r.publicSignals)) + "]");
    return { bytes: coder.encode(["uint256[2]", "uint256[2][2]", "uint256[2]"], c.slice(0, 3)), ms };
  }
  async function propose(h, p, sensor = sid) {
    const id = sha("id" + n++),
      rc = await (
        await reg.connect(inv).proposeEvidence(id, h, sensor, ethers.keccak256(p.bytes), { value: E1 })
      ).wait();
    return {
      pid: ethers.solidityPackedKeccak256(["bytes32", "uint256"], [id, rc.blockNumber]),
      gas: Number(rc.gasUsed),
      id,
    };
  }
  const vote = async (i, pid, a, p) =>
    Number((await (await reg.connect(V[i]).submitValidatorVote(pid, a, p.bytes)).wait()).gasUsed);
  before(async () => {
    ed = await require("circomlibjs").buildEddsa("bn128");
    F = ed.babyJub.F;
  });
  beforeEach(async () => {
    s = await ethers.getSigners();
    [admin, inv] = s;
    V = s.slice(2, 7);
    const ver = await (await ethers.getContractFactory("Groth16Verifier")).deploy();
    reg = await (await ethers.getContractFactory("ForensicCustodyRegistry")).deploy(await ver.getAddress());
    await reg.grantRole(await reg.INVESTIGATOR_ROLE(), inv.address);
    for (const v of V) {
      await reg.addValidator(v.address);
      await reg.connect(v).stakeAsValidator({ value: E1 });
    }
    const [x, y] = pub(good);
    await reg.registerSensor(sid, x, y);
  });
  after(() => {
    fs.mkdirSync("results", { recursive: true });
    fs.writeFileSync("results/contract.json", JSON.stringify(out, null, 1));
    console.log(JSON.stringify(out));
  });
  it("accepts 30 honest items and records gas and proof time", async () => {
    const pg = [],
      vg = [],
      tot = [],
      ms = [];
    for (let k = 0; k < 30; k++) {
      const h = sha("evidence" + k),
        p = await prove(h, good),
        q = await propose(h, p);
      let t = q.gas;
      pg.push(q.gas);
      ms.push(p.ms);
      for (let i = 0; i < 4; i++) {
        const g = await vote(i, q.pid, true, p);
        vg.push(g);
        t += g;
      }
      tot.push(t);
      expect((await reg.proposals(q.pid)).approvalCount).to.equal(4n);
      expect((await reg.proposals(q.pid)).processed).to.equal(true);
    }
    Object.assign(out, { propose: stat(pg), vote: stat(vg), admission: stat(tot), prove_ms: stat(ms) });
  });
  const invalid = async (h, p) => {
    const q = await propose(h, p);
    for (let i = 0; i < 5; i++) await vote(i, q.pid, true, p);
    const r = await reg.proposals(q.pid);
    expect(r.approvalCount).to.equal(0n);
    expect(r.processed).to.equal(true);
    for (const v of V) expect(await reg.validatorStakes(v.address)).to.equal((E1 * 9n) / 10n);
  };
  it("T1 unregistered key: no approval even if all five validators assert valid; all slashed", async () =>
    invalid(sha("x"), await prove(sha("x"), evil)));
  it("T2 signature reused on other evidence: same outcome", async () =>
    invalid(sha("y"), await prove(sha("z"), good)));
  it("T3 vote with a proof other than the committed one reverts", async () => {
    const p = await prove(sha("w"), good),
      q = await propose(sha("w"), p);
    await expect(
      reg.connect(V[0]).submitValidatorVote(q.pid, false, "0x" + "00".repeat(256)),
    ).to.be.revertedWith("wrong proof");
  });
  it("T4 unknown sensor reverts", async () => {
    await expect(propose(sha("w"), { bytes: "0x01" }, sha("nope"))).to.be.revertedWith("unknown sensor");
  });
  it("T5 one dishonest validator is slashed 10% and does not block valid evidence", async () => {
    const p = await prove(sha("a"), good),
      q = await propose(sha("a"), p);
    await vote(0, q.pid, false, p);
    for (let i = 1; i < 5; i++) await vote(i, q.pid, true, p);
    expect((await reg.proposals(q.pid)).approvalCount).to.equal(4n);
    expect(await reg.validatorStakes(V[0].address)).to.equal((E1 * 9n) / 10n);
  });
  it("T6 two dishonest validators block valid evidence, and both are slashed", async () => {
    const p = await prove(sha("b"), good),
      q = await propose(sha("b"), p);
    await vote(0, q.pid, false, p);
    await vote(1, q.pid, false, p);
    for (let i = 2; i < 5; i++) await vote(i, q.pid, true, p);
    const r = await reg.proposals(q.pid);
    expect(r.approvalCount).to.equal(3n);
    expect(r.processed).to.equal(true);
    for (const i of [0, 1]) expect(await reg.validatorStakes(V[i].address)).to.equal((E1 * 9n) / 10n);
  });
  it("T7 double vote, duplicate evidence id, outsider vote and sixth validator revert", async () => {
    const p = await prove(sha("c"), good),
      q = await propose(sha("c"), p);
    await vote(0, q.pid, true, p);
    await expect(reg.connect(V[0]).submitValidatorVote(q.pid, true, p.bytes)).to.be.revertedWith(
      "already voted",
    );
    await expect(
      reg.connect(inv).proposeEvidence(q.id, sha("c"), sid, sha("p"), { value: E1 }),
    ).to.be.revertedWith("duplicate evidenceId");
    await expect(reg.connect(s[9]).submitValidatorVote(q.pid, true, p.bytes)).to.be.reverted;
    await expect(reg.addValidator(s[9].address)).to.be.revertedWith("validator set full");
    await expect(reg.grantRole(await reg.VALIDATOR_ROLE(), s[9].address)).to.be.reverted;
  });
  it("T8 same evidence under a second identifier reverts, during the vote and after admission", async () => {
    const p = await prove(sha("d"), good),
      q = await propose(sha("d"), p);
    await expect(propose(sha("d"), p)).to.be.revertedWith("evidence already registered");
    for (let i = 0; i < 4; i++) await vote(i, q.pid, true, p);
    await expect(propose(sha("d"), p)).to.be.revertedWith("evidence already registered");
  });
  it("T9 valid evidence blocked by two dishonest votes can be proposed again and admitted", async () => {
    const p = await prove(sha("f"), good),
      q = await propose(sha("f"), p);
    await vote(0, q.pid, false, p);
    await vote(1, q.pid, false, p);
    for (let i = 2; i < 5; i++) await vote(i, q.pid, true, p);
    const q2 = await propose(sha("f"), p);
    for (let i = 0; i < 4; i++) await vote(i, q2.pid, true, p);
    expect((await reg.proposals(q2.pid)).approvalCount).to.equal(4n);
  });
});
