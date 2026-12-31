// Usage: node network/delay.js MS   Forwards ports 30501-30505 to the node ports 30401-30405 and holds
// every chunk for MS milliseconds in each direction. Used with "setup.sh ... delay", which makes the nodes dial these ports.
const net = require("net"),
  ms = +process.argv[2];
const pipe = (a, b) => {
  a.on("data", (d) => setTimeout(() => b.writable && b.write(d), ms));
  a.on("close", () => setTimeout(() => b.destroy(), ms));
  a.on("error", () => {});
};
for (let i = 1; i < 6; i++)
  net
    .createServer((c) => {
      const t = net.connect(30400 + i, "127.0.0.1");
      c.setNoDelay(true);
      t.setNoDelay(true);
      pipe(c, t);
      pipe(t, c);
    })
    .listen(30500 + i, "127.0.0.1");
