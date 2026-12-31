require("@nomicfoundation/hardhat-toolbox");
module.exports = {
  solidity: { version: "0.8.19", settings: { optimizer: { enabled: true, runs: 200 } } },
  networks: { hardhat: { blockGasLimit: 60000000 } },
  mocha: { timeout: 600000 },
};
