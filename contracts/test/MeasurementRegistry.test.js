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
  let owner, other, client1, client2, relayer;
  let contract, passkey;

  beforeEach(async function () {
    [owner, other, client1, client2, relayer] = await ethers.getSigners();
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
    await seeded.setSuccessor(other.address);
    expect(await seeded.configVersion()).to.equal(9n);
  });

  it("owner manages database measurements directly", async function () {
    await contract.addDBMeasurements([M(1), M(2)]);
    expect(await contract.isDBMeasurement(M(1))).to.equal(true);
    expect(await contract.dbMeasurements()).to.deep.equal([M(1), M(2)]);
    await contract.removeDBMeasurements([M(1)]);
    expect(await contract.isDBMeasurement(M(1))).to.equal(false);
    expect(await contract.dbMeasurements()).to.deep.equal([M(2)]);
  });

  it("strangers cannot manage lists", async function () {
    await expect(contract.connect(other).addDBMeasurements([M(1)])).to.be.revertedWith("only owner or passkey");
    await expect(contract.connect(other).setUpgradeTarget(M(9))).to.be.revertedWith("only owner or passkey");
    await expect(contract.connect(other).setPasskey(1, 2)).to.be.revertedWith("only owner");
  });

  it("passkey manages lists through executeWithPasskey", async function () {
    const data = contract.interface.encodeFunctionData("addDBMeasurements", [[M(3), M(4)]]);
    await passkeyCall(contract, relayer, passkey, data);
    expect(await contract.dbMeasurements()).to.deep.equal([M(3), M(4)]);

    const data2 = contract.interface.encodeFunctionData("addClientMeasurements", [[M(5)]]);
    await passkeyCall(contract, relayer, passkey, data2);
    expect(await contract.isClientMeasurement(M(5))).to.equal(true);
    expect(await contract.clientMeasurements()).to.deep.equal([M(5)]);

    const data3 = contract.interface.encodeFunctionData("setUpgradeTarget", [M(6)]);
    await passkeyCall(contract, relayer, passkey, data3);
    expect(await contract.upgradeTarget()).to.equal(M(6));
  });

  it("passkey signatures cannot be replayed", async function () {
    const data = contract.interface.encodeFunctionData("addDBMeasurements", [[M(3)]]);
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
    const data = contract.interface.encodeFunctionData("addDBMeasurements", [[M(3)]]);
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
    const data = contract.interface.encodeFunctionData("addDBMeasurements", [[M(3)]]);
    await expect(passkeyCall(contract, relayer, passkey, data)).to.be.revertedWith("bad passkey signature");
    await passkeyCall(contract, relayer, fresh, data);
    expect(await contract.isDBMeasurement(M(3))).to.equal(true);
  });

  it("owner can do everything the passkey can, directly", async function () {
    await contract.addClientMeasurements([M(7)]);
    await contract.setUpgradeTarget(M(8));
    expect(await contract.isClientMeasurement(M(7))).to.equal(true);
    expect(await contract.upgradeTarget()).to.equal(M(8));
    await contract.clearUpgradeTarget();
    expect(await contract.upgradeTarget()).to.equal(ethers.ZeroHash);
  });

  it("clients register and update their own measurement", async function () {
    await contract.connect(client1).registerClient(M(11));
    expect(await contract.isClientMeasurement(M(11))).to.equal(true);
    expect(await contract.clientMeasurements()).to.deep.equal([M(11)]);

    await contract.connect(client1).updateMyClientMeasurement(M(12));
    expect(await contract.isClientMeasurement(M(11))).to.equal(false);
    expect(await contract.isClientMeasurement(M(12))).to.equal(true);
    expect(await contract.clientMeasurements()).to.deep.equal([M(12)]);
    expect(await contract.clientMeasurementOf(client1.address)).to.equal(M(12));
  });

  it("a client cannot take another client's measurement or update without registering", async function () {
    await contract.connect(client1).registerClient(M(11));
    await expect(contract.connect(client2).registerClient(M(11))).to.be.revertedWith("measurement taken");
    await expect(contract.connect(client2).updateMyClientMeasurement(M(13))).to.be.revertedWith("not registered");
    await expect(contract.connect(client1).registerClient(M(14))).to.be.revertedWith("already registered");
  });

  it("owner sets a successor; passkey cannot", async function () {
    await contract.setSuccessor(other.address);
    expect(await contract.successor()).to.equal(other.address);
    const data = contract.interface.encodeFunctionData("setSuccessor", [client1.address]);
    await expect(passkeyCall(contract, relayer, passkey, data)).to.be.revertedWith("only owner");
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

  it("config version only increases, on config changes", async function () {
    expect(await contract.configVersion()).to.equal(0n);
    const key = ethers.keccak256(ethers.toUtf8Bytes("ratls.config.rpc"));
    await contract.setConfig([key], [ethers.toUtf8Bytes("https://rpc.example.invalid")]);
    expect(await contract.configVersion()).to.equal(1n);
    await contract.setSuccessor(other.address);
    expect(await contract.configVersion()).to.equal(2n);
    await contract.addDBMeasurements([M(1)]);
    expect(await contract.configVersion()).to.equal(2n);
  });

  it("managed and self-registered clients share one view", async function () {
    await contract.addClientMeasurements([M(20)]);
    await contract.connect(client1).registerClient(M(21));
    expect(await contract.clientMeasurements()).to.deep.equal([M(20), M(21)]);
    await expect(contract.connect(client2).registerClient(M(20))).to.be.revertedWith("measurement managed");
  });

  it("owner removes managed client measurements", async function () {
    await contract.addClientMeasurements([M(1), M(2), M(3)]);
    await contract.removeClientMeasurements([M(1)]);
    expect(await contract.isClientMeasurement(M(1))).to.equal(false);
    expect(await contract.isClientMeasurement(M(2))).to.equal(true);
    expect(await contract.clientMeasurements()).to.deep.equal([M(3), M(2)]);
    // Removing an entry that is not in the list is a no-op.
    await contract.removeClientMeasurements([M(9)]);
    expect(await contract.clientMeasurements()).to.deep.equal([M(3), M(2)]);
    // Removal also works through the passkey.
    const data = contract.interface.encodeFunctionData("removeClientMeasurements", [[M(2)]]);
    await passkeyCall(contract, relayer, passkey, data);
    expect(await contract.clientMeasurements()).to.deep.equal([M(3)]);
  });

  it("clearPasskey disables passkey execution until a new passkey is set", async function () {
    await contract.clearPasskey();
    expect(await contract.passkeySet()).to.equal(false);
    const data = contract.interface.encodeFunctionData("addDBMeasurements", [[M(3)]]);
    await expect(passkeyCall(contract, relayer, passkey, data)).to.be.revertedWith("no passkey");
    const fresh = makePasskey();
    await contract.setPasskey(fresh.x, fresh.y);
    expect(await contract.passkeySet()).to.equal(true);
    await passkeyCall(contract, relayer, fresh, data);
    expect(await contract.isDBMeasurement(M(3))).to.equal(true);
  });

  it("ownership transfers to a new owner and the old owner loses its rights", async function () {
    await expect(contract.transferOwnership(ethers.ZeroAddress)).to.be.revertedWith("zero address");
    await contract.transferOwnership(other.address);
    expect(await contract.owner()).to.equal(other.address);
    await expect(contract.addDBMeasurements([M(1)])).to.be.revertedWith("only owner or passkey");
    await contract.connect(other).addDBMeasurements([M(1)]);
    expect(await contract.isDBMeasurement(M(1))).to.equal(true);
    // The new owner can also replace the passkey.
    const fresh = makePasskey();
    await contract.connect(other).setPasskey(fresh.x, fresh.y);
    expect(await contract.passkeySet()).to.equal(true);
  });

  it("setConfig rejects mismatched key and value counts", async function () {
    const k1 = ethers.keccak256(ethers.toUtf8Bytes("ratls.config.rpc"));
    const k2 = ethers.keccak256(ethers.toUtf8Bytes("ratls.config.chainId"));
    const v = ethers.toUtf8Bytes("x");
    await expect(contract.setConfig([k1, k2], [v])).to.be.revertedWith("length mismatch");
    await expect(contract.setConfig([k1], [v, v])).to.be.revertedWith("length mismatch");
    // A rejected call must not bump the configuration version.
    expect(await contract.configVersion()).to.equal(0n);
  });

  it("executeWithPasskey rejects a malformed signature length", async function () {
    const data = contract.interface.encodeFunctionData("addDBMeasurements", [[M(3)]]);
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
    await expect(contract.addDBMeasurements([ethers.ZeroHash])).to.be.revertedWith("zero measurement");
    await expect(contract.addClientMeasurements([ethers.ZeroHash])).to.be.revertedWith("zero measurement");
    await expect(contract.setUpgradeTarget(ethers.ZeroHash)).to.be.revertedWith("zero measurement");
    await expect(contract.connect(client1).registerClient(ethers.ZeroHash)).to.be.revertedWith("zero measurement");
  });

  it("a client cannot update to a taken or managed measurement", async function () {
    await contract.connect(client1).registerClient(M(11));
    await contract.connect(client2).registerClient(M(13));
    await expect(contract.connect(client1).updateMyClientMeasurement(M(13))).to.be.revertedWith("measurement taken");
    await contract.addClientMeasurements([M(15)]);
    await expect(contract.connect(client1).updateMyClientMeasurement(M(15))).to.be.revertedWith("measurement managed");
    await expect(contract.connect(client1).updateMyClientMeasurement(ethers.ZeroHash)).to.be.revertedWith("zero measurement");
    // The failed updates leave the registration unchanged.
    expect(await contract.clientMeasurementOf(client1.address)).to.equal(M(11));
  });
});
