// Needs the five nodes running and build/proofs.json. Usage: node network/bench.js MODE
//   one K N REP [DESIGN] [DELAY_MS]  closed load, K items in progress; DESIGN = every | once | only
//   open RATE SECONDS REP            items arrive at random times, RATE per second on average, and are proved during the run
//   fault VOTERS NAME | attack | missing REPS
const { ethers } = require("ethers"),
  fs = require("fs"),
  http = require("http"),
  c = require("./common");
const DESIGN = {
  every: "ForensicCustodyRegistry",
  once: "alternatives/VerifyOnceRegistry",
  only: "alternatives/VerifyOnlyRegistry",
};
const art = (n) => JSON.parse(fs.readFileSync(`artifacts/contracts/${n}.sol/${n.split("/").pop()}.json`)),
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
let design = "every",
  I = new ethers.Interface(art(DESIGN.every).abi);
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
async function deploy(window = 150) {
  I = new ethers.Interface(art(DESIGN[design]).abi);
  for (const n of c.names)
    nonce[n] = Number(await rpc(1, "eth_getTransactionCount", [W[n].address, "latest"]));
  const v = await wait(1, await send("admin", null, art("Groth16Verifier").bytecode, 0n, 3000000));
  const r = await wait(
    1,
    await send(
      "admin",
      null,
      art(DESIGN[design]).bytecode +
        ethers.AbiCoder.defaultAbiCoder()
          .encode(
            design === "only" ? ["address"] : ["address", "uint256"],
            design === "only" ? [v.contractAddress] : [v.contractAddress, window],
          )
          .slice(2),
      0n,
      5000000,
    ),
  );
  const A = r.contractAddress,
    h = [];
  const call = (w, f, a, x) => send(w, A, I.encodeFunctionData(f, a), x).then((t) => h.push(t));
  await call("admin", "grantRole", [ethers.id("INVESTIGATOR_ROLE"), W.proposer.address]);
  await call("admin", "registerSensor", [sid, ...P.pk]);
  if (design !== "only")
    for (let i = 1; i < 6; i++) await call("admin", "addValidator", [W["v" + i].address]);
  for (const t of h) if ((await wait(1, t)).status !== "0x1") throw new Error("setup");
  h.length = 0;
  if (design !== "only") for (let i = 1; i < 6; i++) await call("v" + i, "stakeAsValidator", [], E1);
  for (const t of h) if ((await wait(1, t)).status !== "0x1") throw new Error("stake");
  return A;
}
async function admit(A, it, voters = ["v1", "v2", "v3", "v4"], via = 1, sayValid = true, hash = it.h) {
  const t0 = Date.now(),
    id = ethers.id("e" + process.pid + "-" + seq++);
  node.proposer = via;
  if (design === "only") {
    const r = await wait(
      via,
      await send("proposer", A, I.encodeFunctionData("admitEvidence", [id, hash, sid, it.p]), 0n, 700000),
    );
    if (r.status !== "0x1") throw new Error("admission failed");
    return { total: Date.now() - t0, propose: 0, vote: 0, pid: id, gas: Number(r.gasUsed) };
  }
  const r = await wait(
    via,
    await send(
      "proposer",
      A,
      I.encodeFunctionData("proposeEvidence", [
        id,
        hash,
        sid,
        design === "once" ? it.p : ethers.keccak256(it.p),
      ]),
      E1,
      800000,
    ),
  );
  if (r.status !== "0x1") throw new Error("propose failed");
  const t1 = Date.now();
  const pid = ethers.solidityPackedKeccak256(["bytes32", "uint256"], [id, BigInt(r.blockNumber)]),
    d = I.encodeFunctionData(
      "submitValidatorVote",
      design === "once" ? [pid, sayValid] : [pid, sayValid, it.p],
    );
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
const stakesOn = async (i, A) => {
  const o = [];
  for (const v of ["v1", "v2", "v3", "v4", "v5"]) {
    const d = I.encodeFunctionData("validatorStakes", [W[v].address]);
    const r = I.decodeFunctionResult(
      "validatorStakes",
      await rpc(i, "eth_call", [{ to: A, data: d }, "latest"]),
    );
    o.push(ethers.formatEther(r[0]));
  }
  return o;
};
const cpu = () => {
  const a = fs.readFileSync("/proc/stat", "utf8").split("\n")[0].trim().split(/\s+/).slice(1, 9).map(Number);
  return { busy: a.reduce((x, y) => x + y, 0) - a[3] - a[4], all: a.reduce((x, y) => x + y, 0) };
};
// Open load: arrivals do not wait for earlier items. One prover process, as in a single gateway.
async function open(rate, secs, rep) {
  const A = await deploy(),
    child = require("child_process").fork(__dirname + "/prover.js");
  await new Promise((r) => child.once("message", r));
  // Arrival times are N uniform draws over the window, that is a Poisson process with a fixed count.
  // Regular arrivals would lock in step with the block period.
  let seed = 1000 * (rep + 1) + Math.round(rate * 100);
  const rnd = () => {
    seed = (seed + 0x6d2b79f5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const N = Math.round(rate * secs),
    times = Array.from({ length: N }, () => rnd() * secs * 1000).sort((a, b) => a - b),
    items = [],
    jobs = [];
  let done = 0,
    maxPending = 0;
  const finished = new Promise((res, rej) =>
    child.on("message", (m) => {
      const x = items[m.id];
      x.start = m.start;
      x.proved = m.end;
      jobs.push(
        admit(A, m)
          .then((r) => {
            x.final = Date.now();
            x.pid = r.pid;
            if (++done === N) res();
          })
          .catch(rej),
      );
    }),
  );
  const t0 = Date.now(),
    c0 = cpu();
  for (let i = 0; i < N; i++) {
    await sleep(Math.max(0, t0 + times[i] - Date.now()));
    items.push({ arrival: Date.now() });
    child.send(i);
    maxPending = Math.max(maxPending, items.length - done);
  }
  await sleep(Math.max(0, t0 + secs * 1000 - Date.now()));
  const c1 = cpu(),
    end = Date.now(),
    inWindow = done;
  await finished;
  child.kill();
  const s = (f) => items.map((x) => f(x) / 1000),
    two = (a) => ({ median: med(a), p95: pct(a, 0.95) });
  return {
    rate,
    seconds: secs,
    items: N,
    completed_in_window: inWindow,
    completion_rate: inWindow / ((end - t0) / 1000),
    pending_at_end: N - inWindow,
    pending_max: maxPending,
    cpu_percent: (100 * (c1.busy - c0.busy)) / (c1.all - c0.all),
    prove_s: two(s((x) => x.proved - x.start)),
    proving_to_final_s: two(s((x) => x.final - x.start)),
    arrival_to_final_s: two(s((x) => x.final - x.arrival)),
    drain_s: (Math.max(...items.map((x) => x.final)) - end) / 1000,
  };
}
// Missing votes, with a voting window of 10 blocks.
async function missing(kind, it) {
  const A = await deploy(10),
    t0 = Date.now(),
    id = ethers.id("m" + process.pid + "-" + seq++),
    el = () => (Date.now() - t0) / 1000;
  const propose = async (i) => {
    const r = await wait(
      1,
      await send(
        "proposer",
        A,
        I.encodeFunctionData("proposeEvidence", [i, it.h, sid, ethers.keccak256(it.p)]),
        E1,
      ),
    );
    if (r.status !== "0x1") throw new Error("propose failed");
    return ethers.solidityPackedKeccak256(["bytes32", "uint256"], [i, BigInt(r.blockNumber)]);
  };
  const vote = async (v, pid, ok = true) => {
    const r = await wait(
      node[v],
      await send(v, A, I.encodeFunctionData("submitValidatorVote", [pid, ok, it.p])),
    );
    if (r.status !== "0x1") throw new Error("vote failed");
  };
  const pid = await propose(id),
    o = { kind };
  const all = (vs, no = []) => Promise.all(vs.map((v) => vote(v, pid, !no.includes(v))));
  if (kind === "delayed vote") {
    await all(["v1", "v2", "v3"]);
    await sleep(8000);
    await vote("v4", pid);
  }
  if (kind === "one scheduled voter absent, fifth votes later") {
    await all(["v1", "v2", "v3"]);
    await sleep(8000);
    await vote("v5", pid);
  }
  if (kind === "one disagreeing vote, fifth votes") {
    await all(["v1", "v2", "v3", "v4", "v5"], ["v4"]);
  }
  if (kind === "two votes missing" || kind === "one disagreeing and one missing") {
    await all(kind === "two votes missing" ? ["v1", "v2", "v3"] : ["v1", "v2", "v3", "v4"], ["v4"]);
    const dl = Number((await prop(1, A, pid)).deadline);
    while (Number(await rpc(1, "eth_blockNumber")) <= dl) await sleep(100);
    const r = await wait(
      1,
      await send("proposer", A, I.encodeFunctionData("closeExpired", [pid]), 0n, 600000),
    );
    if (r.status !== "0x1") throw new Error("close failed");
  }
  o.resolution_s = el();
  await sleep(2500);
  o.per_node = [];
  for (let i = 1; i < 6; i++) {
    const z = await prop(i, A, pid);
    o.per_node.push([Number(z.approvalCount), Number(z.rejectCount), z.processed, z.expired]);
  }
  o.stakes_per_node = [];
  for (let i = 1; i < 6; i++) o.stakes_per_node.push(await stakesOn(i, A));
  if (o.per_node[0][3]) {
    const p2 = await propose(ethers.id("again" + process.pid + "-" + seq++));
    await Promise.all(["v1", "v2", "v3", "v5"].map((v) => vote(v, p2)));
    o.retry_admitted = Number((await prop(1, A, p2)).approvalCount) === 4;
  }
  return o;
}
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
  if (design === "only") {
    for (const x of o)
      for (let i = 1; i < 6; i++) {
        const d = I.encodeFunctionData("records", [x.pid]);
        const z = I.decodeFunctionResult("records", await rpc(i, "eth_call", [{ to: A, data: d }, "latest"]));
        if (z.blockNumber === 0n) agree = false;
      }
  } else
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
    gas_median: med(o.map((x) => x.gas)),
    all_nodes_agree: agree,
  };
}
(async () => {
  const m = process.argv[2],
    out = [];
  const save = (n, x) => fs.writeFileSync(`results/${n}.json`, JSON.stringify(x, null, 1));
  if (m === "one") {
    const [k, n, rep] = process.argv.slice(3, 6).map(Number);
    design = process.argv[6] || "every";
    const r = { rep, design, delay_ms: +(process.argv[7] || 0), ...(await level(k, n)) };
    console.log(JSON.stringify(r));
    fs.appendFileSync("results/network_load.jsonl", JSON.stringify(r) + "\n");
  }
  if (m === "open") {
    const [rate, secs, rep] = process.argv.slice(3).map(Number);
    const r = { rep, ...(await open(rate, secs, rep)) };
    console.log(JSON.stringify(r));
    fs.appendFileSync("results/network_open.jsonl", JSON.stringify(r) + "\n");
  }
  if (m === "missing") {
    for (let i = 0; i < +process.argv[3]; i++)
      for (const k of [
        "delayed vote",
        "one scheduled voter absent, fifth votes later",
        "one disagreeing vote, fifth votes",
        "one disagreeing and one missing",
        "two votes missing",
      ]) {
        const r = { rep: i, ...(await missing(k, P.items[i])) };
        console.log(JSON.stringify(r));
        fs.appendFileSync("results/network_missing.jsonl", JSON.stringify(r) + "\n");
      }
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
    for (let i = 1; i < 6; i++) stakes.push(await stakesOn(i, A));
    const r = { per_node_state: st, stakes_per_node: stakes };
    console.log(JSON.stringify(r));
    save("network_attack", r);
  }
  process.exit(0);
})().catch((e) => {
  console.error("ERROR", e.message);
  process.exit(1);
});
