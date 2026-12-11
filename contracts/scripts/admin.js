// Admin actions for the MeasurementRegistry contract, driven by
// environment variables so shell scripts can compose them. Run with
// `npx hardhat run scripts/admin.js --network localhost` against a
// local node. The signer is the node's first account, which is the
// contract owner after deployment.
//
// Actions (env ACTION):
//   deploy    Deploy a fresh MeasurementRegistry, its
//             configuration version starting at 0. Prints ADDR=.
//   setup     Populate the contract at env CONTRACT: register the
//             NODEM measurement in the node list and write the
//             rpc, chainId, nodes and tcbPolicy configuration
//             entries in one setConfig call.
//   migrate   Deploy a successor seeded with the current
//             configuration version of the contract at env OLD, so
//             the version sequence continues across the migration;
//             populate it like setup, then point OLD at it with
//             setSuccessor. Prints ADDR= of the successor.
//   set-successor
//             Point the contract at env CONTRACT to the address
//             at env SUCCESSOR with setSuccessor. The successor
//             need not be a contract. Prints SET_DONE.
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
  // The NTP server list and the collateral endpoint are ordinary
  // configuration entries under the same rules; they are written
  // when the caller supplies them.
  if (process.env.NTP_SERVERS_JSON) {
    keys.push(ethers.keccak256(ethers.toUtf8Bytes("ratls.config.ntpServers")));
    values.push(ethers.toUtf8Bytes(process.env.NTP_SERVERS_JSON));
  }
  if (process.env.COLLATERAL_URL) {
    keys.push(ethers.keccak256(ethers.toUtf8Bytes("ratls.config.collateralUrl")));
    values.push(ethers.toUtf8Bytes(process.env.COLLATERAL_URL));
  }
  return { keys, values };
}

async function setup(contract) {
  const { keys, values } = configEntries();
  await (await contract.addNodeMeasurements([process.env.NODEM])).wait();
  await (await contract.setConfig(keys, values)).wait();
  const version = await contract.configVersion();
  console.log(`SETUP_DONE version=${version}`);
}

async function main() {
  const action = process.env.ACTION;
  const factory = await ethers.getContractFactory("MeasurementRegistry");
  if (action === "deploy") {
    const c = await factory.deploy(0);
    await c.waitForDeployment();
    console.log(`ADDR=${await c.getAddress()}`);
  } else if (action === "setup") {
    const c = factory.attach(process.env.CONTRACT);
    await setup(c);
  } else if (action === "migrate") {
    const old = factory.attach(process.env.OLD);
    // Seed the successor with the predecessor's current
    // configuration version: the version is one continuous
    // sequence across the migration chain, so the successor
    // continues from where the predecessor stands instead of
    // restarting at zero.
    const seed = await old.configVersion();
    const c = await factory.deploy(seed);
    await c.waitForDeployment();
    const addr = await c.getAddress();
    await setup(c);
    await (await old.setSuccessor(addr)).wait();
    console.log(`ADDR=${addr}`);
  } else if (action === "set-successor") {
    const c = factory.attach(process.env.CONTRACT);
    await (await c.setSuccessor(process.env.SUCCESSOR)).wait();
    const version = await c.configVersion();
    console.log(`SET_DONE version=${version}`);
  } else {
    throw new Error(`unknown ACTION ${action}`);
  }
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
