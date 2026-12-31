// Usage: node network/bench.js MODE   (one K N REP | fault VOTERS NAME | attack). Needs the five nodes running and build/proofs.json.
const { ethers } = require("ethers"),
  fs = require("fs"),
  http = require("http"),
  c = require("./common");
const art = (n) => JSON.parse(fs.readFileSync(`artifacts/contracts/${n}.sol/${n}.json`)),
  E1 = ethers.parseEther("1"),
  sleep = (m) => new Promise((r) => setTimeout(r, m));
const agent = new http.Agent({ keepAlive: true, maxSockets: 64 });
const rpc = (i, method, params = []) =>
  new Promise((ok, no) => {
    const b = JSON.stringify({ jsonrpc: "2.0", id: 1, method, params });
    const q = http.request(
      {
        host: "127.0.0.1",
        port: 8600 + i,
        method: "POST",
        agent,
        timeout: 20000,
        headers: { "content-type": "application/json", "content-length": Buffer.byteLength(b) },
      },
      (r) => {
        let s = "";
        r.on("data", (d) => (s += d));
        r.on("end", () => {
          try {
            const j = JSON.parse(s);
            j.error ? no(new Error(j.error.message)) : ok(j.result);
          } catch (e) {
            no(e);
          }
        });
      },
    );
    q.on("error", no);
    q.on("timeout", () => q.destroy(new Error("timeout")));
    q.end(b);
  });
const W = Object.fromEntries(c.names.map((n) => [n, new ethers.Wallet(c.key(n))])),
  nonce = {},
  node = { admin: 1, proposer: 1, v1: 1, v2: 2, v3: 3, v4: 4, v5: 5 };
const I = new ethers.Interface(art("ForensicCustodyRegistry").abi);
async function send(who, to, data, value = 0n, gas = 500000) {
  const n = nonce[who]++;
  const raw = await W[who].signTransaction({
    chainId: 1337,
    type: 0,
    nonce: n,
    to,
    data,
    value,
    gasLimit: gas,
    gasPrice: 0,
  });
  return rpc(node[who], "eth_sendRawTransaction", [raw]);
}
async function wait(i, h, lim = 60000) {
  const t = Date.now();
  for (;;) {
    const r = await rpc(i, "eth_getTransactionReceipt", [h]);
    if (r) return r;
    if (Date.now() - t > lim) throw new Error("receipt timeout");
    await sleep(50);
  }
}
const med = (a) => {
    a = [...a].sort((x, y) => x - y);
    const m = a.length >> 1;
    return a.length % 2 ? a[m] : (a[m - 1] + a[m]) / 2;
  },
  pct = (a, p) => [...a].sort((x, y) => x - y)[Math.min(a.length - 1, Math.ceil(p * a.length) - 1)];
const P = JSON.parse(fs.readFileSync("build/proofs.json")),
  sid = ethers.id("sensor-1");
let seq = 0;
async function deploy() {
  for (const n of c.names)
    nonce[n] = Number(await rpc(1, "eth_getTransactionCount", [W[n].address, "latest"]));
  const v = await wait(1, await send("admin", null, art("Groth16Verifier").bytecode, 0n, 3000000));
  const r = await wait(
    1,
    await send(
      "admin",
      null,
      art("ForensicCustodyRegistry").bytecode +
        ethers.AbiCoder.defaultAbiCoder().encode(["address"], [v.contractAddress]).slice(2),
      0n,
      5000000,
    ),
  );
  const A = r.contractAddress,
    h = [];
  const call = (w, f, a, x) => send(w, A, I.encodeFunctionData(f, a), x).then((t) => h.push(t));
  await call("admin", "grantRole", [ethers.id("INVESTIGATOR_ROLE"), W.proposer.address]);
  await call("admin", "registerSensor", [sid, ...P.pk]);
  for (let i = 1; i < 6; i++) await call("admin", "addValidator", [W["v" + i].address]);
  for (const t of h) if ((await wait(1, t)).status !== "0x1") throw new Error("setup");
  h.length = 0;
  for (let i = 1; i < 6; i++) await call("v" + i, "stakeAsValidator", [], E1);
  for (const t of h) if ((await wait(1, t)).status !== "0x1") throw new Error("stake");
  return A;
}
async function admit(A, it, voters = ["v1", "v2", "v3", "v4"], via = 1, sayValid = true, hash = it.h) {
  const t0 = Date.now(),
    id = ethers.id("e" + process.pid + "-" + seq++);
  node.proposer = via;
  const r = await wait(
    via,
    await send(
      "proposer",
      A,
      I.encodeFunctionData("proposeEvidence", [id, hash, sid, ethers.keccak256(it.p)]),
      E1,
    ),
  );
  if (r.status !== "0x1") throw new Error("propose failed");
  const t1 = Date.now();
  const pid = ethers.solidityPackedKeccak256(["bytes32", "uint256"], [id, BigInt(r.blockNumber)]),
    d = I.encodeFunctionData("submitValidatorVote", [pid, sayValid, it.p]);
  const rs = await Promise.all(voters.map(async (v) => wait(node[v], await send(v, A, d))));
  const t2 = Date.now();
  if (rs.some((x) => x.status !== "0x1")) throw new Error("vote failed");
  return {
    total: t2 - t0,
    propose: t1 - t0,
    vote: t2 - t1,
    pid,
    gas: [r, ...rs].reduce((s, x) => s + Number(x.gasUsed), 0),
  };
}
const prop = async (i, A, pid) =>
  I.decodeFunctionResult(
    "proposals",
    await rpc(i, "eth_call", [{ to: A, data: I.encodeFunctionData("proposals", [pid]) }, "latest"]),
  );
async function level(k, n) {
  const A = await deploy();
  let q = 0;
  const o = [],
    t = Date.now();
  await Promise.all(
    Array.from({ length: k }, async () => {
      while (q < n) o.push(await admit(A, P.items[q++]));
    }),
  );
  const s = (Date.now() - t) / 1000;
  await sleep(2500);
  let agree = true;
  for (const x of o)
    for (let i = 1; i < 6; i++) {
      const z = await prop(i, A, x.pid);
      if (Number(z.approvalCount) !== 4 || !z.processed) agree = false;
    }
  return {
    concurrency: k,
    items: n,
    seconds: s,
    throughput: n / s,
    latency_median_s: med(o.map((x) => x.total)) / 1000,
    latency_p95_s:
      pct(
        o.map((x) => x.total),
        0.95,
      ) / 1000,
    all_nodes_agree: agree,
  };
}
(async () => {
  const m = process.argv[2],
    out = [];
  const save = (n, x) => fs.writeFileSync(`results/${n}.json`, JSON.stringify(x, null, 1));
  if (m === "one") {
    const [k, n, rep] = process.argv.slice(3).map(Number);
    const r = { rep, ...(await level(k, n)) };
    console.log(JSON.stringify(r));
    fs.appendFileSync("results/network_load.jsonl", JSON.stringify(r) + "\n");
  }
  if (m === "fault") {
    node.v5 = 1;
    const voters = process.argv[3].split(","),
      A = await deploy(),
      L = [];
    for (let i = 0; i < 15; i++) L.push((await admit(A, P.items[i], voters, node[voters[0]])).total / 1000);
    const r = { voters, items: L.length, latency_median_s: med(L), latency_p95_s: pct(L, 0.95) };
    console.log(JSON.stringify(r));
    save("network_fault_" + process.argv[4], r);
  }
  if (m === "attack") {
    const A = await deploy(),
      all = ["v1", "v2", "v3", "v4", "v5"];
    const a = await admit(A, P.items[0], all, 1, true, ethers.id("forged"));
    await sleep(2500);
    const st = [];
    for (let i = 1; i < 6; i++) {
      const z = await prop(i, A, a.pid);
      st.push([Number(z.approvalCount), Number(z.rejectCount), z.processed]);
    }
    const stakes = [];
    for (const v of all)
      stakes.push(
        ethers.formatEther(
          I.decodeFunctionResult(
            "validatorStakes",
            await rpc(1, "eth_call", [
              { to: A, data: I.encodeFunctionData("validatorStakes", [W[v].address]) },
              "latest",
            ]),
          )[0],
        ),
      );
    const r = { per_node_state: st, stakes };
    console.log(JSON.stringify(r));
    save("network_attack", r);
  }
  process.exit(0);
})().catch((e) => {
  console.error("ERROR", e.message);
  process.exit(1);
});
