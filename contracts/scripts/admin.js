// Admin actions for the MeasurementRegistry contract, driven by
// environment variables so shell scripts can compose them. Run with
// `npx hardhat run scripts/admin.js --network localhost` against a
// local node. The signer is the node's first account, which is the
// contract owner after deployment.
//
// Actions (env ACTION):
//   deploy    Deploy a fresh MeasurementRegistry. Prints ADDR=.
//   setup     Populate the contract at env CONTRACT: register the
//             DBM and CLM measurements and write the rpc, chainId,
//             nodes and tcbPolicy configuration entries in one
//             setConfig call. Env BUMP repeats the setConfig call
//             that many extra times, raising configVersion.
//   migrate   Deploy a successor, populate it like setup (with
//             BUMP), then point the contract at env OLD to it with
//             setSuccessor. Prints ADDR= of the successor.
const { ethers } = require("hardhat");

function configEntries() {
  const coder = ethers.AbiCoder.defaultAbiCoder();
  const keys = [
    ethers.keccak256(ethers.toUtf8Bytes("ratls.config.rpc")),
    ethers.keccak256(ethers.toUtf8Bytes("ratls.config.chainId")),
    ethers.keccak256(ethers.toUtf8Bytes("ratls.config.nodes")),
    ethers.keccak256(ethers.toUtf8Bytes("ratls.config.tcbPolicy")),
  ];
  const values = [
    ethers.toUtf8Bytes(process.env.RPC_URL),
    coder.encode(["uint256"], [BigInt(process.env.CHAIN_ID)]),
    ethers.toUtf8Bytes(process.env.NODES_JSON),
    ethers.toUtf8Bytes(process.env.TCB_POLICY_JSON),
  ];
  return { keys, values };
}

async function setup(contract) {
  const { keys, values } = configEntries();
  await (await contract.addDBMeasurements([process.env.DBM])).wait();
  await (await contract.addClientMeasurements([process.env.CLM])).wait();
  const bump = parseInt(process.env.BUMP || "0", 10);
  for (let i = 0; i <= bump; i++) {
    await (await contract.setConfig(keys, values)).wait();
  }
  const version = await contract.configVersion();
  console.log(`SETUP_DONE version=${version}`);
}

async function main() {
  const action = process.env.ACTION;
  const factory = await ethers.getContractFactory("MeasurementRegistry");
  if (action === "deploy") {
    const c = await factory.deploy();
    await c.waitForDeployment();
    console.log(`ADDR=${await c.getAddress()}`);
  } else if (action === "setup") {
    const c = factory.attach(process.env.CONTRACT);
    await setup(c);
  } else if (action === "migrate") {
    const c = await factory.deploy();
    await c.waitForDeployment();
    const addr = await c.getAddress();
    await setup(c);
    const old = factory.attach(process.env.OLD);
    await (await old.setSuccessor(addr)).wait();
    console.log(`ADDR=${addr}`);
  } else {
    throw new Error(`unknown ACTION ${action}`);
  }
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
