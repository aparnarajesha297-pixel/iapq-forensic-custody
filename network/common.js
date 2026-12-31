const { ethers } = require("ethers");
const crypto = require("crypto");
const key = (s) =>
  "0x" +
  crypto
    .createHash("sha256")
    .update("lab-only " + s)
    .digest("hex"); // public lab keys
const names = ["admin", "proposer", "v1", "v2", "v3", "v4", "v5"];
module.exports = { key, names, address: (n) => new ethers.Wallet(key(n)).address };
