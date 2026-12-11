const { expect } = require("chai");
const { ethers } = require("hardhat");
const { p256 } = require("@noble/curves/p256");

const M = (n) => ethers.zeroPadValue(ethers.toBeHex(n), 32);

function makePasskey() {
  const priv = p256.utils.randomPrivateKey();
  const pub = p256.getPublicKey(priv, false); // 65 bytes, 0x04 || X || Y
  const x = BigInt("0x" + Buffer.from(pub.slice(1, 33)).toString("hex"));
  const y = BigInt("0x" + Buffer.from(pub.slice(33, 65)).toString("hex"));
  return { priv, x, y };
}


// P256.verify (OpenZeppelin) only accepts low-S signatures; normalize.
function signDigest(passkey, digestHex) {
  const sig = p256.sign(ethers.getBytes(digestHex), passkey.priv, { prehash: false });
  const n = p256.CURVE.n;
  const sVal = sig.s > n / 2n ? n - sig.s : sig.s;
  const out = new Uint8Array(64);
  out.set(ethers.getBytes(ethers.zeroPadValue(ethers.toBeHex(sig.r), 32)), 0);
  out.set(ethers.getBytes(ethers.zeroPadValue(ethers.toBeHex(sVal), 32)), 32);
  return out;
}

async function passkeyCall(contract, signer, passkey, data) {
  const nonce = await contract.passkeyNonce();
  const { chainId } = await ethers.provider.getNetwork();
  const digest = ethers.keccak256(
    ethers.AbiCoder.defaultAbiCoder().encode(
      ["uint256", "address", "uint256", "bytes"],
      [chainId, await contract.getAddress(), nonce, data]
    )
  );
  const sigBytes = signDigest(passkey, digest);
  return contract.connect(signer).executeWithPasskey(data, nonce, sigBytes);
}

describe("MeasurementRegistry", function () {
  let owner, other, relayer;
  let contract, passkey;

  beforeEach(async function () {
    [owner, other, relayer] = await ethers.getSigners();
    const Factory = await ethers.getContractFactory("MeasurementRegistry");
    contract = await Factory.deploy(0);
    passkey = makePasskey();
    await contract.setPasskey(passkey.x, passkey.y);
  });

  it("a deployment seeded with an initial version continues the sequence from there", async function () {
    const Factory = await ethers.getContractFactory("MeasurementRegistry");
    const seeded = await Factory.deploy(7);
    expect(await seeded.configVersion()).to.equal(7n);
    const key = ethers.keccak256(ethers.toUtf8Bytes("ratls.config.rpc"));
    await seeded.setConfig([key], [ethers.toUtf8Bytes("http://127.0.0.1:8545")]);
    expect(await seeded.configVersion()).to.equal(8n);
    const successor = await Factory.deploy(8);
    await seeded.setSuccessor(await successor.getAddress());
    expect(await seeded.configVersion()).to.equal(9n);
  });

  it("owner manages node measurements directly", async function () {
    await contract.addNodeMeasurements([M(1), M(2)]);
    expect(await contract.isNodeMeasurement(M(1))).to.equal(true);
    expect(await contract.nodeMeasurements()).to.deep.equal([M(1), M(2)]);
    await contract.removeNodeMeasurements([M(1)]);
    expect(await contract.isNodeMeasurement(M(1))).to.equal(false);
    expect(await contract.nodeMeasurements()).to.deep.equal([M(2)]);
  });

  it("the node list is the only measurement list the contract keeps", async function () {
    // The combined node has one measurement list: nodes check each
    // other against it, and app clients check the node they open a
    // session with against the same list. There is no client list
    // and no self-registration surface left in the ABI.
    for (const name of [
      "addClientMeasurements",
      "removeClientMeasurements",
      "clientMeasurements",
      "isClientMeasurement",
      "registerClient",
      "updateMyClientMeasurement",
      "clientMeasurementOf",
      "clientOwnerOf",
    ]) {
      const found = contract.interface.fragments.some((f) => f.name === name);
      expect(found, name).to.equal(false);
    }
    await contract.addNodeMeasurements([M(1), M(2)]);
    const list = await contract.nodeMeasurements();
    expect(list).to.deep.equal([M(1), M(2)]);
    expect(await contract.isNodeMeasurement(list[0])).to.equal(true);
    expect(await contract.isNodeMeasurement(M(9))).to.equal(false);
  });

  it("owner removes node measurements; removal of an absent entry is a no-op", async function () {
    await contract.addNodeMeasurements([M(1), M(2), M(3)]);
    await contract.removeNodeMeasurements([M(1)]);
    expect(await contract.isNodeMeasurement(M(1))).to.equal(false);
    expect(await contract.isNodeMeasurement(M(2))).to.equal(true);
    expect(await contract.nodeMeasurements()).to.deep.equal([M(3), M(2)]);
    await contract.removeNodeMeasurements([M(9)]);
    expect(await contract.nodeMeasurements()).to.deep.equal([M(3), M(2)]);
    // Removal also works through the passkey.
    const data = contract.interface.encodeFunctionData("removeNodeMeasurements", [[M(2)]]);
    await passkeyCall(contract, relayer, passkey, data);
    expect(await contract.nodeMeasurements()).to.deep.equal([M(3)]);
  });

  it("strangers cannot manage lists", async function () {
    await expect(contract.connect(other).addNodeMeasurements([M(1)])).to.be.revertedWith("only owner or passkey");
    await expect(contract.connect(other).setUpgradeTarget(M(9))).to.be.revertedWith("only owner or passkey");
    await expect(contract.connect(other).setPasskey(1, 2)).to.be.revertedWith("only owner");
  });

  it("passkey manages lists through executeWithPasskey", async function () {
    const data = contract.interface.encodeFunctionData("addNodeMeasurements", [[M(3), M(4)]]);
    await passkeyCall(contract, relayer, passkey, data);
    expect(await contract.nodeMeasurements()).to.deep.equal([M(3), M(4)]);

    const data3 = contract.interface.encodeFunctionData("setUpgradeTarget", [M(6)]);
    await passkeyCall(contract, relayer, passkey, data3);
    expect(await contract.upgradeTarget()).to.equal(M(6));
  });

  it("passkey signatures cannot be replayed", async function () {
    const data = contract.interface.encodeFunctionData("addNodeMeasurements", [[M(3)]]);
    const nonce = await contract.passkeyNonce();
    const { chainId } = await ethers.provider.getNetwork();
    const digest = ethers.keccak256(
      ethers.AbiCoder.defaultAbiCoder().encode(
        ["uint256", "address", "uint256", "bytes"],
        [chainId, await contract.getAddress(), nonce, data]
      )
    );
    const sig = signDigest(passkey, digest);
    await contract.connect(relayer).executeWithPasskey(data, nonce, sig);
    await expect(contract.connect(relayer).executeWithPasskey(data, nonce, sig)).to.be.revertedWith("bad nonce");
  });

  it("a wrong passkey signature is rejected", async function () {
    const wrong = makePasskey();
    const data = contract.interface.encodeFunctionData("addNodeMeasurements", [[M(3)]]);
    await expect(passkeyCall(contract, relayer, wrong, data)).to.be.revertedWith("bad passkey signature");
  });

  it("passkey cannot replace itself or the owner", async function () {
    const other2 = makePasskey();
    const data = contract.interface.encodeFunctionData("setPasskey", [other2.x, other2.y]);
    await expect(passkeyCall(contract, relayer, passkey, data)).to.be.revertedWith("only owner");
    const data2 = contract.interface.encodeFunctionData("transferOwnership", [other.address]);
    await expect(passkeyCall(contract, relayer, passkey, data2)).to.be.revertedWith("only owner");
  });

  it("owner replaces the passkey; the old one stops working", async function () {
    const fresh = makePasskey();
    await contract.setPasskey(fresh.x, fresh.y);
    const data = contract.interface.encodeFunctionData("addNodeMeasurements", [[M(3)]]);
    await expect(passkeyCall(contract, relayer, passkey, data)).to.be.revertedWith("bad passkey signature");
    await passkeyCall(contract, relayer, fresh, data);
    expect(await contract.isNodeMeasurement(M(3))).to.equal(true);
  });

  it("owner can do everything the passkey can, directly", async function () {
    await contract.addNodeMeasurements([M(7)]);
    await contract.setUpgradeTarget(M(8));
    expect(await contract.isNodeMeasurement(M(7))).to.equal(true);
    expect(await contract.upgradeTarget()).to.equal(M(8));
    await contract.clearUpgradeTarget();
    expect(await contract.upgradeTarget()).to.equal(ethers.ZeroHash);
  });

  it("owner sets a successor; passkey cannot", async function () {
    const Factory = await ethers.getContractFactory("MeasurementRegistry");
    const successor = await Factory.deploy(0);
    const successorAddr = await successor.getAddress();
    await contract.setSuccessor(successorAddr);
    expect(await contract.successor()).to.equal(successorAddr);
    const data = contract.interface.encodeFunctionData("setSuccessor", [successorAddr]);
    await expect(passkeyCall(contract, relayer, passkey, data)).to.be.revertedWith("only owner");
  });

  it("setSuccessor rejects the zero address and an address without code", async function () {
    await expect(contract.setSuccessor(ethers.ZeroAddress)).to.be.revertedWith("zero address");
    await expect(contract.setSuccessor(other.address)).to.be.revertedWith("successor has no code");
    expect(await contract.successor()).to.equal(ethers.ZeroAddress);
  });

  it("contract-held config is set by owner or passkey and read back", async function () {
    const key = ethers.keccak256(ethers.toUtf8Bytes("ratls.config.rpc"));
    const val = ethers.toUtf8Bytes("https://rpc.example.invalid");
    await contract.setConfig([key], [val]);
    expect(await contract.getConfig(key)).to.equal(ethers.hexlify(val));

    const key2 = ethers.keccak256(ethers.toUtf8Bytes("ratls.config.chainId"));
    const val2 = ethers.toBeHex(42161, 32);
    const data = contract.interface.encodeFunctionData("setConfig", [[key2], [val2]]);
    await passkeyCall(contract, relayer, passkey, data);
    expect(await contract.getConfig(key2)).to.equal(val2);
  });

  it("config version increases on every configuration change", async function () {
    // Every operation that changes state a reader's
    // configuration identity covers bumps the version exactly
    // once: config entries, the node list, the upgrade target,
    // the passkey, and the successor pointer.
    let v = await contract.configVersion();
    const step = async (tx) => {
      await tx;
      v += 1n;
      expect(await contract.configVersion()).to.equal(v);
    };
    const key = ethers.keccak256(ethers.toUtf8Bytes("ratls.config.rpc"));
    await step(contract.setConfig([key], [ethers.toUtf8Bytes("https://rpc.example.invalid")]));
    await step(contract.addNodeMeasurements([M(1)]));
    await step(contract.removeNodeMeasurements([M(1)]));
    await step(contract.setUpgradeTarget(M(9)));
    await step(contract.clearUpgradeTarget());
    const fresh = makePasskey();
    await step(contract.setPasskey(fresh.x, fresh.y));
    await step(contract.clearPasskey());
    const Factory = await ethers.getContractFactory("MeasurementRegistry");
    const successor = await Factory.deploy(0);
    await step(contract.setSuccessor(await successor.getAddress()));
  });

  it("setPasskey validates the point and resets the nonce", async function () {
    // Use the passkey once so its nonce has advanced.
    const data = contract.interface.encodeFunctionData("addNodeMeasurements", [[M(3)]]);
    await passkeyCall(contract, relayer, passkey, data);
    expect(await contract.passkeyNonce()).to.equal(1n);
    // Replacing the key restarts the nonce sequence.
    const fresh = makePasskey();
    await contract.setPasskey(fresh.x, fresh.y);
    expect(await contract.passkeyNonce()).to.equal(0n);
    // Clearing resets it too.
    await passkeyCall(contract, relayer, fresh, data);
    expect(await contract.passkeyNonce()).to.equal(1n);
    await contract.clearPasskey();
    expect(await contract.passkeyNonce()).to.equal(0n);
    // Invalid points are rejected: (0,0) and (1,1) are not on
    // the curve, and a coordinate at the field prime is out of
    // the field.
    await expect(contract.setPasskey(0, 0)).to.be.revertedWith("passkey point not on curve");
    await expect(contract.setPasskey(1, 1)).to.be.revertedWith("passkey point not on curve");
    const p = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFFn;
    await expect(contract.setPasskey(p, 2)).to.be.revertedWith("passkey point out of field");
    expect(await contract.passkeySet()).to.equal(false);
  });

  it("transferOwnership clears the passkey", async function () {
    const data = contract.interface.encodeFunctionData("addNodeMeasurements", [[M(3)]]);
    await passkeyCall(contract, relayer, passkey, data);
    expect(await contract.passkeyNonce()).to.equal(1n);
    await contract.transferOwnership(other.address);
    expect(await contract.passkeySet()).to.equal(false);
    expect(await contract.passkeyNonce()).to.equal(0n);
    await expect(passkeyCall(contract, relayer, passkey, data)).to.be.revertedWith("no passkey");
  });

  it("clearPasskey disables passkey execution until a new passkey is set", async function () {
    await contract.clearPasskey();
    expect(await contract.passkeySet()).to.equal(false);
    const data = contract.interface.encodeFunctionData("addNodeMeasurements", [[M(3)]]);
    await expect(passkeyCall(contract, relayer, passkey, data)).to.be.revertedWith("no passkey");
    const fresh = makePasskey();
    await contract.setPasskey(fresh.x, fresh.y);
    expect(await contract.passkeySet()).to.equal(true);
    await passkeyCall(contract, relayer, fresh, data);
    expect(await contract.isNodeMeasurement(M(3))).to.equal(true);
  });

  it("ownership transfers to a new owner and the old owner loses its rights", async function () {
    await expect(contract.transferOwnership(ethers.ZeroAddress)).to.be.revertedWith("zero address");
    await contract.transferOwnership(other.address);
    expect(await contract.owner()).to.equal(other.address);
    await expect(contract.addNodeMeasurements([M(1)])).to.be.revertedWith("only owner or passkey");
    await contract.connect(other).addNodeMeasurements([M(1)]);
    expect(await contract.isNodeMeasurement(M(1))).to.equal(true);
    // The new owner can also replace the passkey.
    const fresh = makePasskey();
    await contract.connect(other).setPasskey(fresh.x, fresh.y);
    expect(await contract.passkeySet()).to.equal(true);
  });

  it("setConfig rejects mismatched key and value counts", async function () {
    const k1 = ethers.keccak256(ethers.toUtf8Bytes("ratls.config.rpc"));
    const k2 = ethers.keccak256(ethers.toUtf8Bytes("ratls.config.chainId"));
    const v = ethers.toUtf8Bytes("x");
    const v0 = await contract.configVersion();
    await expect(contract.setConfig([k1, k2], [v])).to.be.revertedWith("length mismatch");
    await expect(contract.setConfig([k1], [v, v])).to.be.revertedWith("length mismatch");
    // A rejected call must not bump the configuration version.
    expect(await contract.configVersion()).to.equal(v0);
  });

  it("executeWithPasskey rejects a malformed signature length", async function () {
    const data = contract.interface.encodeFunctionData("addNodeMeasurements", [[M(3)]]);
    const nonce = await contract.passkeyNonce();
    const { chainId } = await ethers.provider.getNetwork();
    const digest = ethers.keccak256(
      ethers.AbiCoder.defaultAbiCoder().encode(
        ["uint256", "address", "uint256", "bytes"],
        [chainId, await contract.getAddress(), nonce, data]
      )
    );
    const sig = signDigest(passkey, digest);
    await expect(
      contract.connect(relayer).executeWithPasskey(data, nonce, sig.slice(0, 32))
    ).to.be.revertedWith("bad signature length");
    const longSig = ethers.concat([sig, "0x00"]);
    await expect(
      contract.connect(relayer).executeWithPasskey(data, nonce, longSig)
    ).to.be.revertedWith("bad signature length");
    // The nonce is untouched by the rejected calls.
    expect(await contract.passkeyNonce()).to.equal(nonce);
  });

  it("zero measurements are rejected everywhere", async function () {
    await expect(contract.addNodeMeasurements([ethers.ZeroHash])).to.be.revertedWith("zero measurement");
    await expect(contract.setUpgradeTarget(ethers.ZeroHash)).to.be.revertedWith("zero measurement");
  });
});
