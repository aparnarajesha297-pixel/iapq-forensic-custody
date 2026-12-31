const c = require("./common");
const o = {};
for (const n of c.names) o[c.address(n).slice(2)] = { balance: "0xd3c21bcecceda1000000" };
require("fs").writeFileSync(__dirname + "/alloc.json", JSON.stringify(o));
