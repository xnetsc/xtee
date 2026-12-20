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
//             carry the predecessor's node list and ALL of its
//             configuration entries into the successor
//             (environment-supplied values overlay the carried
//             ones; an entry the environment does not mention is
//             carried, never dropped), then point OLD at it with
//             setSuccessor. Prints ADDR= of the successor.
//   set-successor
//             Point the contract at env CONTRACT to the address
//             at env SUCCESSOR with setSuccessor. The successor
//             must be a deployed contract; the contract itself
//             rejects the zero address and codeless addresses.
//             Prints SET_DONE.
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
  // The NTP server list, the collateral endpoint and the PCCS
  // endpoint are ordinary configuration entries under the same
  // rules; they are written when the caller supplies them.
  if (process.env.NTP_SERVERS_JSON) {
    keys.push(ethers.keccak256(ethers.toUtf8Bytes("ratls.config.ntpServers")));
    values.push(ethers.toUtf8Bytes(process.env.NTP_SERVERS_JSON));
  }
  if (process.env.COLLATERAL_URL) {
    keys.push(ethers.keccak256(ethers.toUtf8Bytes("ratls.config.collateralUrl")));
    values.push(ethers.toUtf8Bytes(process.env.COLLATERAL_URL));
  }
  if (process.env.PCCS_URL) {
    keys.push(ethers.keccak256(ethers.toUtf8Bytes("ratls.config.pccsUrl")));
    values.push(ethers.toUtf8Bytes(process.env.PCCS_URL));
  }
  // The OIDC signing algorithm is an optional entry under the
  // same rules: when OIDC_SIGNING_ALG is not supplied the
  // entry is not written, and the node's issuer creates its
  // key under the default ecdsa_secp256r1_sha256. A supplied
  // value is a TLS-standard algorithm name (rsa_pkcs1_sha256,
  // rsa_pkcs1_sha384, rsa_pkcs1_sha512,
  // ecdsa_secp256r1_sha256, ecdsa_secp384r1_sha384,
  // ecdsa_secp521r1_sha512, mldsa65); the node reads it only
  // at the issuer key's creation.
  if (process.env.OIDC_SIGNING_ALG) {
    keys.push(ethers.keccak256(ethers.toUtf8Bytes("ratls.config.oidcSigningAlg")));
    values.push(ethers.toUtf8Bytes(process.env.OIDC_SIGNING_ALG));
  }
  // The contract CA bundle is a pair of entries under the same
  // rules: the URL the bundle's standalone bytes are fetched
  // from and the SHA-256 of those bytes. They are written
  // together or not at all: a URL with no hash would make its
  // server a trust root, and the node refuses a state carrying
  // only one of them, so this script refuses it first.
  if (process.env.CA_BUNDLE_URL || process.env.CA_BUNDLE_HASH) {
    if (!process.env.CA_BUNDLE_URL || !process.env.CA_BUNDLE_HASH) {
      throw new Error("CA_BUNDLE_URL and CA_BUNDLE_HASH are a pair: supply both or neither");
    }
    keys.push(ethers.keccak256(ethers.toUtf8Bytes("ratls.config.caBundleUrl")));
    values.push(ethers.toUtf8Bytes(process.env.CA_BUNDLE_URL));
    keys.push(ethers.keccak256(ethers.toUtf8Bytes("ratls.config.caBundleHash")));
    values.push(ethers.toUtf8Bytes(process.env.CA_BUNDLE_HASH));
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

// The configuration entry names readers resolve. A migration
// carries every one of them that is present on the predecessor.
const CONFIG_ENTRY_NAMES = [
  "ratls.config.rpc",
  "ratls.config.chainId",
  "ratls.config.nodes",
  "ratls.config.tcbPolicy",
  "ratls.config.ntpServers",
  "ratls.config.collateralUrl",
  "ratls.config.pccsUrl",
  "ratls.config.oidcSigningAlg",
  "ratls.config.caBundleUrl",
  "ratls.config.caBundleHash",
];

// envEntries is configEntries without the requirement that the
// base entries be supplied: each entry appears only when its
// environment variable is set.
function envEntries() {
  const coder = ethers.AbiCoder.defaultAbiCoder();
  const out = new Map();
  const put = (name, value) => out.set(ethers.keccak256(ethers.toUtf8Bytes(name)), value);
  if (process.env.RPC_URL) put("ratls.config.rpc", ethers.toUtf8Bytes(process.env.RPC_URL));
  if (process.env.CHAIN_ID) put("ratls.config.chainId", coder.encode(["uint256"], [BigInt(process.env.CHAIN_ID)]));
  if (process.env.NODES_JSON) put("ratls.config.nodes", ethers.toUtf8Bytes(process.env.NODES_JSON));
  if (process.env.TCB_POLICY_JSON) put("ratls.config.tcbPolicy", ethers.toUtf8Bytes(process.env.TCB_POLICY_JSON));
  if (process.env.NTP_SERVERS_JSON) put("ratls.config.ntpServers", ethers.toUtf8Bytes(process.env.NTP_SERVERS_JSON));
  if (process.env.COLLATERAL_URL) put("ratls.config.collateralUrl", ethers.toUtf8Bytes(process.env.COLLATERAL_URL));
  if (process.env.PCCS_URL) put("ratls.config.pccsUrl", ethers.toUtf8Bytes(process.env.PCCS_URL));
  if (process.env.OIDC_SIGNING_ALG) put("ratls.config.oidcSigningAlg", ethers.toUtf8Bytes(process.env.OIDC_SIGNING_ALG));
  if (process.env.CA_BUNDLE_URL || process.env.CA_BUNDLE_HASH) {
    if (!process.env.CA_BUNDLE_URL || !process.env.CA_BUNDLE_HASH) {
      throw new Error("CA_BUNDLE_URL and CA_BUNDLE_HASH are a pair: supply both or neither");
    }
    put("ratls.config.caBundleUrl", ethers.toUtf8Bytes(process.env.CA_BUNDLE_URL));
    put("ratls.config.caBundleHash", ethers.toUtf8Bytes(process.env.CA_BUNDLE_HASH));
  }
  return out;
}

// carriedEntries computes the configuration the successor of old
// starts from: every entry present on the predecessor, overlaid
// with the environment-supplied entries. No entry is silently
// dropped for a missing environment variable.
async function carriedEntries(old) {
  const out = new Map();
  for (const name of CONFIG_ENTRY_NAMES) {
    const key = ethers.keccak256(ethers.toUtf8Bytes(name));
    const val = await old.getConfig(key);
    if (val && val !== "0x") {
      out.set(key, val);
    }
  }
  for (const [k, v] of envEntries()) {
    out.set(k, v);
  }
  return { keys: [...out.keys()], values: [...out.values()] };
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
    // Carry the predecessor's state over: its node list (plus
    // env NODEM when supplied) and all of its configuration
    // entries, so the successor serves the same configuration
    // the predecessor served, at the continued version.
    const nodes = new Set(await old.nodeMeasurements());
    if (process.env.NODEM) {
      nodes.add(process.env.NODEM);
    }
    if (nodes.size > 0) {
      await (await c.addNodeMeasurements([...nodes])).wait();
    }
    const { keys, values } = await carriedEntries(old);
    if (keys.length > 0) {
      await (await c.setConfig(keys, values)).wait();
    }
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
