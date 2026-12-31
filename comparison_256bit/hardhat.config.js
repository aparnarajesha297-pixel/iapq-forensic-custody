require("@nomicfoundation/hardhat-toolbox");
// The verifier with 256 public bits is above the 24,576-byte limit, so the limit is switched off here.
module.exports = {
  solidity: { version: "0.8.19", settings: { optimizer: { enabled: true, runs: 200 } } },
  networks: { hardhat: { allowUnlimitedContractSize: true, blockGasLimit: 60000000 } },
  mocha: { timeout: 1200000 },
};
