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

// The test relying party and origin the simulated browser
// reports.
const RP_ID = "example.com";
const ORIGIN = "https://example.com";

// A simulated WebAuthn authenticator holding one passkey,
// together with the browser-side client that produces
// clientDataJSON. The facility is simulated locally (a fresh
// P-256 key pair, no real authenticator), but the simulation
// speaks only standard WebAuthn at its boundary: respond()
// takes a request in the shape of
// PublicKeyCredentialRequestOptions and returns an assertion
// response in the standard AuthenticatorAssertionResponse
// shape, with the signature DER-encoded as real authenticators
// return it. Inside the boundary the key signs the standard
// WebAuthn message, authenticatorData concatenated with the
// SHA-256 hash of clientDataJSON; nothing outside the boundary
// ever handles a raw signature or a custom digest.
//
// behavior models a different authenticator or ceremony for
// the negative tests: ceremonyType is the type written into
// clientDataJSON ("webauthn.get" for an authentication
// ceremony), userPresent controls the user-presence flag in
// authenticatorData.
function makeAuthenticator(passkey, behavior = {}) {
  let signCount = 0;
  return {
    respond(request) {
      const clientDataJSON = new TextEncoder().encode(
        JSON.stringify({
          type: behavior.ceremonyType ?? "webauthn.get",
          challenge: Buffer.from(request.challenge).toString("base64url"),
          origin: request.origin,
          crossOrigin: false,
        })
      );
      signCount += 1;
      const counter = new Uint8Array(4);
      new DataView(counter.buffer).setUint32(0, signCount, false);
      // User verified, with or without user presence.
      const flags = behavior.userPresent === false ? 0x04 : 0x05;
      const authenticatorData = ethers.concat([
        ethers.getBytes(ethers.sha256(ethers.toUtf8Bytes(request.rpId))),
        new Uint8Array([flags]),
        counter,
      ]);
      const messageHash = ethers.sha256(
        ethers.concat([
          ethers.getBytes(authenticatorData),
          ethers.getBytes(ethers.sha256(clientDataJSON)),
        ])
      );
      const sig = p256.sign(ethers.getBytes(messageHash), passkey.priv, { prehash: false });
      return {
        authenticatorData: ethers.getBytes(authenticatorData),
        clientDataJSON,
        signature: sig.toDERRawBytes(),
      };
    },
  };
}

// A fresh random nonce for one passkey call, generated
// off-chain by the caller. The contract keeps no nonce state
// the caller must read: it only records which nonces have
// been used.
function randomNonce() {
  return BigInt(ethers.hexlify(ethers.randomBytes(32)));
}

// Build the standard WebAuthn request authorising `data` on
// `contract` under `nonce`. The challenge is the contract's
// binding digest over the chain id, the contract address, the
// nonce and the full call data (or challengeData, for the test
// that binds the challenge to a different call than the one
// submitted; or chainIdOverride, for the test that builds the
// challenge for a different chain than the one the contract is
// deployed on). Building the request and obtaining the
// assertion involves no contract interaction at all; the
// chain is only touched when the verification call is
// submitted.
async function buildRequest(contract, data, nonce, challengeData, chainIdOverride) {
  const { chainId } = await ethers.provider.getNetwork();
  const digest = ethers.keccak256(
    ethers.AbiCoder.defaultAbiCoder().encode(
      ["uint256", "address", "uint256", "bytes"],
      [chainIdOverride ?? chainId, await contract.getAddress(), nonce, challengeData ?? data]
    )
  );
  return {
    challenge: ethers.getBytes(digest),
    rpId: RP_ID,
    origin: ORIGIN,
    userVerification: "preferred",
    timeout: 60000,
  };
}

// Extract the executeWithPasskey parameters from a standard
// assertion response. authenticatorData and clientDataJSON go
// on chain exactly as returned; the signature arrives
// DER-encoded (the standard response shape) and is split into
// the r and s values the contract's verifier takes, with s
// normalized to low-S as OpenZeppelin's P256 verifier
// requires; the indexes locate the type and challenge fields
// inside clientDataJSON for the on-chain verifier.
function responseToAuth(response) {
  const clientDataJSON = new TextDecoder().decode(response.clientDataJSON);
  const sig = p256.Signature.fromDER(response.signature);
  const n = p256.CURVE.n;
  const sVal = sig.s > n / 2n ? n - sig.s : sig.s;
  return {
    r: ethers.zeroPadValue(ethers.toBeHex(sig.r), 32),
    s: ethers.zeroPadValue(ethers.toBeHex(sVal), 32),
    challengeIndex: clientDataJSON.indexOf('"challenge":"'),
    typeIndex: clientDataJSON.indexOf('"type":"'),
    authenticatorData: response.authenticatorData,
    clientDataJSON,
  };
}

async function passkeyCall(contract, signer, authenticator, data) {
  const nonce = randomNonce();
  const request = await buildRequest(contract, data, nonce);
  const auth = responseToAuth(authenticator.respond(request));
  return contract.connect(signer).executeWithPasskey(data, nonce, auth);
}

describe("MeasurementRegistry", function () {
  let owner, other, relayer;
  let contract, passkey, authenticator;

  beforeEach(async function () {
    [owner, other, relayer] = await ethers.getSigners();
    const Factory = await ethers.getContractFactory("MeasurementRegistry");
    contract = await Factory.deploy(0);
    passkey = makePasskey();
    authenticator = makeAuthenticator(passkey);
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
    await passkeyCall(contract, relayer, authenticator, data);
    expect(await contract.nodeMeasurements()).to.deep.equal([M(3)]);
  });

  it("strangers cannot manage lists", async function () {
    await expect(contract.connect(other).addNodeMeasurements([M(1)])).to.be.revertedWith("only owner or passkey");
    await expect(contract.connect(other).addUpgradePairs([M(9)], [M(8)])).to.be.revertedWith("only owner or passkey");
    await expect(contract.connect(other).setPasskey(1, 2)).to.be.revertedWith("only owner");
  });

  it("passkey manages lists through executeWithPasskey", async function () {
    const data = contract.interface.encodeFunctionData("addNodeMeasurements", [[M(3), M(4)]]);
    await passkeyCall(contract, relayer, authenticator, data);
    expect(await contract.nodeMeasurements()).to.deep.equal([M(3), M(4)]);

    const data3 = contract.interface.encodeFunctionData("addUpgradePairs", [[M(5)], [M(6)]]);
    await passkeyCall(contract, relayer, authenticator, data3);
    expect(await contract.upgradeTargetOf(M(5))).to.equal(M(6));
  });

  it("a passkey assertion cannot be replayed", async function () {
    const data = contract.interface.encodeFunctionData("addNodeMeasurements", [[M(3)]]);
    const nonce = randomNonce();
    const request = await buildRequest(contract, data, nonce);
    const auth = responseToAuth(authenticator.respond(request));
    await contract.connect(relayer).executeWithPasskey(data, nonce, auth);
    // The nonce is marked used, so the same assertion cannot
    // authorise the call a second time.
    await expect(contract.connect(relayer).executeWithPasskey(data, nonce, auth)).to.be.revertedWith(
      "nonce already used"
    );
  });

  it("a fresh assertion over an already used nonce is rejected", async function () {
    const data = contract.interface.encodeFunctionData("addNodeMeasurements", [[M(3)]]);
    const nonce = randomNonce();
    const first = responseToAuth(authenticator.respond(await buildRequest(contract, data, nonce)));
    await contract.connect(relayer).executeWithPasskey(data, nonce, first);
    // A brand new assertion (advanced signature counter, new
    // signature) over the same nonce is otherwise valid; it is
    // the reuse of the nonce that rejects it.
    const second = responseToAuth(authenticator.respond(await buildRequest(contract, data, nonce)));
    await expect(contract.connect(relayer).executeWithPasskey(data, nonce, second)).to.be.revertedWith(
      "nonce already used"
    );
    expect(await contract.nodeMeasurements()).to.deep.equal([M(3)]);
  });

  it("the submitting account is irrelevant to the passkey path", async function () {
    // Authority on this path comes from the passkey alone:
    // executeWithPasskey verifies the assertion and nothing
    // about the submitting account, so the same authorisation
    // succeeds whoever relays it, a stranger or the owner.
    const data = contract.interface.encodeFunctionData("addNodeMeasurements", [[M(3)]]);
    await passkeyCall(contract, other, authenticator, data);
    expect(await contract.isNodeMeasurement(M(3))).to.equal(true);
    const data2 = contract.interface.encodeFunctionData("addNodeMeasurements", [[M(4)]]);
    await passkeyCall(contract, owner, authenticator, data2);
    expect(await contract.isNodeMeasurement(M(4))).to.equal(true);
  });

  it("a wrong passkey signature is rejected", async function () {
    const wrong = makeAuthenticator(makePasskey());
    const data = contract.interface.encodeFunctionData("addNodeMeasurements", [[M(3)]]);
    const nonce = randomNonce();
    const request = await buildRequest(contract, data, nonce);
    const auth = responseToAuth(wrong.respond(request));
    await expect(contract.connect(relayer).executeWithPasskey(data, nonce, auth)).to.be.revertedWith(
      "bad passkey signature"
    );
  });

  it("an assertion does not authorise a call other than the one its challenge binds", async function () {
    const bound = contract.interface.encodeFunctionData("addNodeMeasurements", [[M(3)]]);
    const submitted = contract.interface.encodeFunctionData("addNodeMeasurements", [[M(4)]]);
    const nonce = randomNonce();
    const request = await buildRequest(contract, submitted, nonce, bound);
    const auth = responseToAuth(authenticator.respond(request));
    await expect(
      contract.connect(relayer).executeWithPasskey(submitted, nonce, auth)
    ).to.be.revertedWith("bad passkey signature");
    expect(await contract.isNodeMeasurement(M(4))).to.equal(false);
  });

  it("an assertion made for a different chain is rejected", async function () {
    const data = contract.interface.encodeFunctionData("addNodeMeasurements", [[M(3)]]);
    const nonce = randomNonce();
    // The challenge binds a chain id other than the one this
    // contract is deployed on. The contract recomputes the
    // expected challenge with its own chain id (block.chainid),
    // which never comes from the submitter, so the assertion
    // cannot verify here even though it is otherwise well
    // formed, signed by the registered key, and addressed to
    // this same contract address.
    const { chainId } = await ethers.provider.getNetwork();
    const request = await buildRequest(contract, data, nonce, undefined, chainId + 1n);
    const auth = responseToAuth(authenticator.respond(request));
    await expect(contract.connect(relayer).executeWithPasskey(data, nonce, auth)).to.be.revertedWith(
      "bad passkey signature"
    );
    expect(await contract.isNodeMeasurement(M(3))).to.equal(false);
  });

  it("assertions of the wrong type or without user presence are rejected", async function () {
    const data = contract.interface.encodeFunctionData("addNodeMeasurements", [[M(3)]]);
    const nonce = randomNonce();
    const request = await buildRequest(contract, data, nonce);
    const create = makeAuthenticator(passkey, { ceremonyType: "webauthn.create" });
    await expect(
      contract
        .connect(relayer)
        .executeWithPasskey(data, nonce, responseToAuth(create.respond(request)))
    ).to.be.revertedWith("bad passkey signature");
    const absent = makeAuthenticator(passkey, { userPresent: false });
    await expect(
      contract
        .connect(relayer)
        .executeWithPasskey(data, nonce, responseToAuth(absent.respond(request)))
    ).to.be.revertedWith("bad passkey signature");
  });

  it("passkey cannot replace itself or the owner", async function () {
    const other2 = makePasskey();
    const data = contract.interface.encodeFunctionData("setPasskey", [other2.x, other2.y]);
    await expect(passkeyCall(contract, relayer, authenticator, data)).to.be.revertedWith("only owner");
    const data2 = contract.interface.encodeFunctionData("transferOwnership", [other.address]);
    await expect(passkeyCall(contract, relayer, authenticator, data2)).to.be.revertedWith("only owner");
  });

  it("owner replaces the passkey; the old one stops working", async function () {
    const fresh = makePasskey();
    await contract.setPasskey(fresh.x, fresh.y);
    const data = contract.interface.encodeFunctionData("addNodeMeasurements", [[M(3)]]);
    await expect(passkeyCall(contract, relayer, authenticator, data)).to.be.revertedWith("bad passkey signature");
    await passkeyCall(contract, relayer, makeAuthenticator(fresh), data);
    expect(await contract.isNodeMeasurement(M(3))).to.equal(true);
  });

  it("owner can do everything the passkey can, directly", async function () {
    await contract.addNodeMeasurements([M(7)]);
    await contract.addUpgradePairs([M(7)], [M(8)]);
    expect(await contract.isNodeMeasurement(M(7))).to.equal(true);
    expect(await contract.upgradeTargetOf(M(7))).to.equal(M(8));
    await contract.removeUpgradePairs([M(7)]);
    expect(await contract.upgradeTargetOf(M(7))).to.equal(ethers.ZeroHash);
  });

  it("owner sets a successor; passkey cannot", async function () {
    const Factory = await ethers.getContractFactory("MeasurementRegistry");
    const successor = await Factory.deploy(0);
    const successorAddr = await successor.getAddress();
    await contract.setSuccessor(successorAddr);
    expect(await contract.successor()).to.equal(successorAddr);
    const data = contract.interface.encodeFunctionData("setSuccessor", [successorAddr]);
    await expect(passkeyCall(contract, relayer, authenticator, data)).to.be.revertedWith("only owner");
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
    await passkeyCall(contract, relayer, authenticator, data);
    expect(await contract.getConfig(key2)).to.equal(val2);
  });

  it("config version increases on every configuration change", async function () {
    // Every operation that changes state a reader's
    // configuration identity covers bumps the version exactly
    // once: config entries, the node list, the upgrade pairs,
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
    const loginHash = ethers.sha256(ethers.toUtf8Bytes("a login public key"));
    await step(contract.setLoginKeys([loginHash], ["ed25519"], [["X25519MLKEM768"]]));
    await step(contract.removeLoginKeys([loginHash]));
    await step(contract.addUpgradePairs([M(1)], [M(9)]));
    await step(contract.removeUpgradePairs([M(1)]));
    const fresh = makePasskey();
    await step(contract.setPasskey(fresh.x, fresh.y));
    await step(contract.clearPasskey());
    const Factory = await ethers.getContractFactory("MeasurementRegistry");
    const successor = await Factory.deploy(0);
    await step(contract.setSuccessor(await successor.getAddress()));
  });

  it("setPasskey validates the point and restarts the used-nonce record", async function () {
    const data = contract.interface.encodeFunctionData("addNodeMeasurements", [[M(3)]]);
    // Consume one nonce under the current key.
    const nonce = randomNonce();
    const useNonce = async (auth) => {
      const request = await buildRequest(contract, data, nonce);
      return contract
        .connect(relayer)
        .executeWithPasskey(data, nonce, responseToAuth(auth.respond(request)));
    };
    await useNonce(authenticator);
    // Replacing the key restarts the record: the same nonce
    // value is usable again under the new key.
    const fresh = makePasskey();
    await contract.setPasskey(fresh.x, fresh.y);
    const freshAuth = makeAuthenticator(fresh);
    await useNonce(freshAuth);
    // Clearing and re-registering restarts it too.
    await contract.clearPasskey();
    await contract.setPasskey(fresh.x, fresh.y);
    await useNonce(freshAuth);
    await contract.clearPasskey();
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
    await passkeyCall(contract, relayer, authenticator, data);
    await contract.transferOwnership(other.address);
    expect(await contract.passkeySet()).to.equal(false);
    await expect(passkeyCall(contract, relayer, authenticator, data)).to.be.revertedWith("no passkey");
  });

  it("clearPasskey disables passkey execution until a new passkey is set", async function () {
    await contract.clearPasskey();
    expect(await contract.passkeySet()).to.equal(false);
    const data = contract.interface.encodeFunctionData("addNodeMeasurements", [[M(3)]]);
    await expect(passkeyCall(contract, relayer, authenticator, data)).to.be.revertedWith("no passkey");
    const fresh = makePasskey();
    await contract.setPasskey(fresh.x, fresh.y);
    expect(await contract.passkeySet()).to.equal(true);
    await passkeyCall(contract, relayer, makeAuthenticator(fresh), data);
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

  it("executeWithPasskey rejects a malformed assertion", async function () {
    const data = contract.interface.encodeFunctionData("addNodeMeasurements", [[M(3)]]);
    const nonce = randomNonce();
    const request = await buildRequest(contract, data, nonce);
    const auth = responseToAuth(authenticator.respond(request));
    // A zero signature does not verify.
    await expect(
      contract
        .connect(relayer)
        .executeWithPasskey(data, nonce, { ...auth, r: ethers.ZeroHash, s: ethers.ZeroHash })
    ).to.be.revertedWith("bad passkey signature");
    // Authenticator data too short to hold the rpIdHash, the
    // flags byte and the signature counter does not verify
    // either.
    await expect(
      contract
        .connect(relayer)
        .executeWithPasskey(data, nonce, { ...auth, authenticatorData: "0x1234" })
    ).to.be.revertedWith("bad passkey signature");
    // The rejected calls did not consume the nonce: the
    // genuine assertion over the same nonce still succeeds.
    await contract.connect(relayer).executeWithPasskey(data, nonce, auth);
    expect(await contract.isNodeMeasurement(M(3))).to.equal(true);
  });

  it("zero measurements are rejected everywhere", async function () {
    await expect(contract.addNodeMeasurements([ethers.ZeroHash])).to.be.revertedWith("zero measurement");
    await expect(contract.addUpgradePairs([ethers.ZeroHash], [M(1)])).to.be.revertedWith("zero measurement");
    await expect(contract.addUpgradePairs([M(1)], [ethers.ZeroHash])).to.be.revertedWith("zero measurement");
  });

  it("upgrade pairs are one-to-one in both directions", async function () {
    await contract.addUpgradePairs([M(1), M(2)], [M(3), M(4)]);
    expect(await contract.upgradeTargetOf(M(1))).to.equal(M(3));
    expect(await contract.upgradeTargetOf(M(2))).to.equal(M(4));
    const [olds, news] = await contract.upgradePairs();
    expect(olds).to.deep.equal([M(1), M(2)]);
    expect(news).to.deep.equal([M(3), M(4)]);
    // A target already paired to a different old measurement is
    // refused: the reverse lookup must have exactly one answer.
    await expect(contract.addUpgradePairs([M(5)], [M(3)])).to.be.revertedWith("upgrade target already paired");
    // Re-pairing an old measurement replaces its target and
    // frees the replaced one.
    await contract.addUpgradePairs([M(1)], [M(6)]);
    expect(await contract.upgradeTargetOf(M(1))).to.equal(M(6));
    await contract.addUpgradePairs([M(5)], [M(3)]);
    expect(await contract.upgradeTargetOf(M(5))).to.equal(M(3));
    // Removal frees both directions.
    await contract.removeUpgradePairs([M(1)]);
    expect(await contract.upgradeTargetOf(M(1))).to.equal(ethers.ZeroHash);
    await contract.addUpgradePairs([M(7)], [M(6)]);
    expect(await contract.upgradeTargetOf(M(7))).to.equal(M(6));
    // The two arrays must be the same length.
    await expect(contract.addUpgradePairs([M(1)], [M(2), M(3)])).to.be.revertedWith("length mismatch");
  });

  // The hash of a stand-in login public key, computed the way a
  // registration's hash always is: SHA-256 over the key's own
  // bytes. The contract stores only the hash.
  const loginHashOf = (label) => ethers.sha256(ethers.toUtf8Bytes(label));

  it("owner registers a login key under its hash and reads it back", async function () {
    const hash = loginHashOf("alice login key");
    await contract.setLoginKeys([hash], ["ed25519"], [["X25519MLKEM768"]]);
    const [keyType, kemTypes] = await contract.getLoginKey(hash);
    expect(keyType).to.equal("ed25519");
    expect(kemTypes).to.deep.equal(["X25519MLKEM768"]);
    // A hash without a registration reads as no key at all.
    const [noType, noKems] = await contract.getLoginKey(loginHashOf("nobody"));
    expect(noType).to.equal("");
    expect(noKems).to.deep.equal([]);
  });

  it("re-registering a login key replaces its record whole", async function () {
    const hash = loginHashOf("alice login key");
    await contract.setLoginKeys([hash], ["ed25519"], [["X25519MLKEM768"]]);
    await contract.setLoginKeys([hash], ["mldsa65"], [["X25519MLKEM768", "SecP256r1MLKEM768"]]);
    const [keyType, kemTypes] = await contract.getLoginKey(hash);
    expect(keyType).to.equal("mldsa65");
    expect(kemTypes).to.deep.equal(["X25519MLKEM768", "SecP256r1MLKEM768"]);
  });

  it("passkey registers login keys through executeWithPasskey", async function () {
    const hash = loginHashOf("bob login key");
    const data = contract.interface.encodeFunctionData("setLoginKeys", [
      [hash],
      ["ecdsa_secp256r1_sha256"],
      [["X25519MLKEM768"]],
    ]);
    await passkeyCall(contract, relayer, authenticator, data);
    const [keyType, kemTypes] = await contract.getLoginKey(hash);
    expect(keyType).to.equal("ecdsa_secp256r1_sha256");
    expect(kemTypes).to.deep.equal(["X25519MLKEM768"]);
  });

  it("strangers cannot manage login keys", async function () {
    const hash = loginHashOf("alice login key");
    await expect(
      contract.connect(other).setLoginKeys([hash], ["ed25519"], [["X25519MLKEM768"]])
    ).to.be.revertedWith("only owner or passkey");
    await contract.setLoginKeys([hash], ["ed25519"], [["X25519MLKEM768"]]);
    await expect(contract.connect(other).removeLoginKeys([hash])).to.be.revertedWith("only owner or passkey");
    const [keyType] = await contract.getLoginKey(hash);
    expect(keyType).to.equal("ed25519");
  });

  it("removing a login key deletes it; removing an absent one is a no-op", async function () {
    const hash = loginHashOf("alice login key");
    await contract.setLoginKeys([hash], ["ed25519"], [["X25519MLKEM768"]]);
    await contract.removeLoginKeys([hash]);
    const [keyType, kemTypes] = await contract.getLoginKey(hash);
    expect(keyType).to.equal("");
    expect(kemTypes).to.deep.equal([]);
    await contract.removeLoginKeys([loginHashOf("never registered")]);
  });

  it("login key registration validates its inputs", async function () {
    const hash = loginHashOf("alice login key");
    const v0 = await contract.configVersion();
    await expect(
      contract.setLoginKeys([hash], ["ed25519", "mldsa65"], [["X25519MLKEM768"]])
    ).to.be.revertedWith("length mismatch");
    await expect(
      contract.setLoginKeys([ethers.ZeroHash], ["ed25519"], [["X25519MLKEM768"]])
    ).to.be.revertedWith("zero pubkey hash");
    await expect(contract.setLoginKeys([hash], [""], [["X25519MLKEM768"]])).to.be.revertedWith("empty key type");
    await expect(contract.setLoginKeys([hash], ["ed25519"], [[]])).to.be.revertedWith("no kem types");
    await expect(contract.setLoginKeys([hash], ["ed25519"], [[""]])).to.be.revertedWith("empty kem type");
    // None of the rejected calls changed anything.
    expect(await contract.configVersion()).to.equal(v0);
    const [keyType] = await contract.getLoginKey(hash);
    expect(keyType).to.equal("");
  });
});

describe("MeasurementRegistry auditors and audit reports", function () {
  let owner, auditorA, auditorB, stranger, relayer;
  let contract, passkey, authenticator;

  beforeEach(async function () {
    [owner, auditorA, auditorB, stranger, relayer] = await ethers.getSigners();
    const Factory = await ethers.getContractFactory("MeasurementRegistry");
    contract = await Factory.deploy(0);
    passkey = makePasskey();
    authenticator = makeAuthenticator(passkey);
    await contract.setPasskey(passkey.x, passkey.y);
  });

  // The block number a transaction landed in and that block's
  // timestamp: the values the contract itself records for the
  // state changes the transaction makes.
  async function txBlock(txPromise) {
    const receipt = await (await txPromise).wait();
    const block = await ethers.provider.getBlock(receipt.blockNumber);
    return { number: BigInt(receipt.blockNumber), time: BigInt(block.timestamp) };
  }

  const REPORT_HASH = (n) => ethers.zeroPadValue(ethers.toBeHex(n), 32);

  it("owner adds an auditor; the contract records the join block and time itself", async function () {
    const at = await txBlock(contract.addAuditor(auditorA.address));
    expect((await contract.auditors(0, 10))[0]).to.deep.equal([auditorA.address]);
    const info = await contract.auditorInfo(auditorA.address);
    expect(info.registered).to.equal(true);
    expect(info.active).to.equal(true);
    expect(info.joinedBlock).to.equal(at.number);
    expect(info.joinedAt).to.equal(at.time);
    expect(info.name).to.equal("");
    // The join was appended to the join history by the
    // contract, with the same block and time.
    const [joins, joinsTotal] = await contract.joinHistory(0, 10);
    expect(joinsTotal).to.equal(1n);
    expect(joins.length).to.equal(1);
    expect(joins[0].auditor).to.equal(auditorA.address);
    expect(joins[0].blockNumber).to.equal(at.number);
    expect(joins[0].blockTime).to.equal(at.time);
    // An address that was never registered reads as such.
    const none = await contract.auditorInfo(stranger.address);
    expect(none.registered).to.equal(false);
    expect(none.active).to.equal(false);
    expect(none.joinedBlock).to.equal(0n);
    expect(none.joinedAt).to.equal(0n);
  });

  it("adding an auditor emits AuditorAdded, and the passkey adds auditors too", async function () {
    await expect(contract.addAuditor(auditorA.address))
      .to.emit(contract, "AuditorAdded")
      .withArgs(auditorA.address);
    const data = contract.interface.encodeFunctionData("addAuditor", [auditorB.address]);
    await passkeyCall(contract, relayer, authenticator, data);
    expect((await contract.auditors(0, 10))[0]).to.deep.equal([auditorA.address, auditorB.address]);
    expect((await contract.joinHistory(0, 10))[1]).to.equal(2n);
  });

  it("strangers cannot manage auditors, and an active auditor cannot be added twice", async function () {
    await expect(contract.connect(stranger).addAuditor(auditorA.address)).to.be.revertedWith(
      "only owner or passkey"
    );
    await expect(contract.addAuditor(ethers.ZeroAddress)).to.be.revertedWith("zero address");
    await contract.addAuditor(auditorA.address);
    await expect(contract.addAuditor(auditorA.address)).to.be.revertedWith("auditor already active");
    await expect(
      contract.connect(stranger).deprecateAuditor(auditorA.address, "no standing")
    ).to.be.revertedWith("only owner or passkey");
    // The refused second add appended no join record.
    expect((await contract.joinHistory(0, 10))[1]).to.equal(1n);
  });

  it("an auditor writes its own profile, and only its own, and only while active", async function () {
    // A wallet that is not an active auditor has no profile
    // to write.
    await expect(
      contract.connect(stranger).setAuditorProfile("X", "d", "https://x.example", "x@example.com")
    ).to.be.revertedWith("not an active auditor");
    await contract.addAuditor(auditorA.address);
    await contract.addAuditor(auditorB.address);
    await contract
      .connect(auditorA)
      .setAuditorProfile(
        "Audit Firm A",
        "Smart contract and enclave audits",
        "https://a.example",
        "a@example.com, +1 555 0100"
      );
    const info = await contract.auditorInfo(auditorA.address);
    expect(info.name).to.equal("Audit Firm A");
    expect(info.description).to.equal("Smart contract and enclave audits");
    expect(info.website).to.equal("https://a.example");
    expect(info.contact).to.equal("a@example.com, +1 555 0100");
    // Auditor B writing its profile leaves A's untouched:
    // the profile written is always the caller's own.
    await contract.connect(auditorB).setAuditorProfile("Firm B", "", "", "");
    expect((await contract.auditorInfo(auditorA.address)).name).to.equal("Audit Firm A");
    expect((await contract.auditorInfo(auditorB.address)).name).to.equal("Firm B");
    // Once deprecated, the auditor can no longer write.
    await contract.deprecateAuditor(auditorA.address, "retired");
    await expect(
      contract.connect(auditorA).setAuditorProfile("New Name", "", "", "")
    ).to.be.revertedWith("not an active auditor");
  });

  it("an active auditor files reports, read back by measurement and by auditor", async function () {
    await contract.addAuditor(auditorA.address);
    const filed = await txBlock(
      contract.connect(auditorA).addAuditReport(M(1), "https://a.example/report-1.pdf", REPORT_HASH(0xf1))
    );
    await expect(
      contract.connect(auditorA).addAuditReport(M(2), "https://a.example/report-2.pdf", REPORT_HASH(0xf2))
    )
      .to.emit(contract, "AuditReportFiled")
      .withArgs(M(2), auditorA.address, REPORT_HASH(0xf2));

    const [forM1, forM1Total] = await contract.auditReports(M(1), 0, 10);
    expect(forM1Total).to.equal(1n);
    expect(forM1.length).to.equal(1);
    expect(forM1[0].auditor).to.equal(auditorA.address);
    expect(forM1[0].measurement).to.equal(M(1));
    expect(forM1[0].reportUrl).to.equal("https://a.example/report-1.pdf");
    expect(forM1[0].reportHash).to.equal(REPORT_HASH(0xf1));
    // The filing block and time are the contract's own record
    // of the filing transaction.
    expect(forM1[0].blockNumber).to.equal(filed.number);
    expect(forM1[0].blockTime).to.equal(filed.time);

    const [byAuditor, byAuditorTotal] = await contract.auditReportsByAuditor(auditorA.address, 0, 10);
    expect(byAuditorTotal).to.equal(2n);
    expect(byAuditor.length).to.equal(2);
    expect(byAuditor[0].measurement).to.equal(M(1));
    expect(byAuditor[1].measurement).to.equal(M(2));
    // A measurement with no reports reads empty.
    const [noReportsM, noReportsMTotal] = await contract.auditReports(M(9), 0, 10);
    expect(noReportsM).to.deep.equal([]);
    expect(noReportsMTotal).to.equal(0n);
  });

  it("filing is rejected from a non-auditor, from a deprecated auditor, and for a zero measurement", async function () {
    await expect(
      contract.connect(stranger).addAuditReport(M(1), "https://x.example/r.pdf", REPORT_HASH(1))
    ).to.be.revertedWith("not an active auditor");
    await contract.addAuditor(auditorA.address);
    await expect(
      contract.connect(auditorA).addAuditReport(ethers.ZeroHash, "https://a.example/r.pdf", REPORT_HASH(1))
    ).to.be.revertedWith("zero measurement");
    await contract.deprecateAuditor(auditorA.address, "compromised key");
    await expect(
      contract.connect(auditorA).addAuditReport(M(1), "https://a.example/r.pdf", REPORT_HASH(1))
    ).to.be.revertedWith("not an active auditor");
    const [noReports, noTotal] = await contract.auditReportsByAuditor(auditorA.address, 0, 10);
    expect(noReports).to.deep.equal([]);
    expect(noTotal).to.equal(0n);
  });

  it("deprecating an address that is not an active auditor is refused", async function () {
    await expect(contract.deprecateAuditor(auditorA.address, "never joined")).to.be.revertedWith(
      "not an active auditor"
    );
    await contract.addAuditor(auditorA.address);
    await contract.deprecateAuditor(auditorA.address, "first");
    await expect(contract.deprecateAuditor(auditorA.address, "second")).to.be.revertedWith(
      "not an active auditor"
    );
    expect((await contract.deprecations(0, 10))[1]).to.equal(1n);
  });

  it("add, deprecate, re-add, deprecate again: two joins and two deprecations, each with its own block, time and reason", async function () {
    // First cycle: join, profile, one report, deprecation.
    const join1 = await txBlock(contract.addAuditor(auditorA.address));
    await contract.connect(auditorA).setAuditorProfile("Firm A", "desc", "https://a.example", "a@example.com");
    await contract.connect(auditorA).addAuditReport(M(1), "https://a.example/r1.pdf", REPORT_HASH(0xa1));
    const dep1 = await txBlock(contract.deprecateAuditor(auditorA.address, "first deprecation"));
    expect((await contract.auditors(0, 10))[0]).to.deep.equal([]);
    let info = await contract.auditorInfo(auditorA.address);
    expect(info.registered).to.equal(true);
    expect(info.active).to.equal(false);
    // Deprecation deleted nothing: the profile and the report
    // of the first cycle still read back.
    expect(info.name).to.equal("Firm A");
    expect((await contract.auditReports(M(1), 0, 10))[1]).to.equal(1n);
    const [firstCycleReports, firstCycleTotal] = await contract.auditReportsByAuditor(
      auditorA.address,
      0,
      10
    );
    expect(firstCycleTotal).to.equal(1n);
    expect(firstCycleReports.length).to.equal(1);

    // Second cycle: reactivation refreshes the joined record,
    // a second report is filed, and a second deprecation lands.
    const join2 = await txBlock(contract.addAuditor(auditorA.address));
    expect(join2.number).to.be.greaterThan(join1.number);
    info = await contract.auditorInfo(auditorA.address);
    expect(info.active).to.equal(true);
    expect(info.joinedBlock).to.equal(join2.number);
    expect(info.joinedAt).to.equal(join2.time);
    await contract.connect(auditorA).addAuditReport(M(2), "https://a.example/r2.pdf", REPORT_HASH(0xa2));
    const dep2 = await txBlock(contract.deprecateAuditor(auditorA.address, "second deprecation"));

    // The join history holds both joins, each with its own
    // block and time. It is read back by pages: two pages of
    // one entry each, every page carrying the total.
    const [joinPage1, joinTotal1] = await contract.joinHistory(0, 1);
    const [joinPage2, joinTotal2] = await contract.joinHistory(1, 1);
    expect(joinTotal1).to.equal(2n);
    expect(joinTotal2).to.equal(2n);
    expect(joinPage1.length).to.equal(1);
    expect(joinPage2.length).to.equal(1);
    const joins = [...joinPage1, ...joinPage2];
    expect(joins[0].auditor).to.equal(auditorA.address);
    expect(joins[0].blockNumber).to.equal(join1.number);
    expect(joins[0].blockTime).to.equal(join1.time);
    expect(joins[1].auditor).to.equal(auditorA.address);
    expect(joins[1].blockNumber).to.equal(join2.number);
    expect(joins[1].blockTime).to.equal(join2.time);

    // The deprecation history holds both deprecations, in
    // order, each with its own block, time and reason, read
    // back by pages the same way.
    const [depPage1, depTotal1] = await contract.deprecations(0, 1);
    const [depPage2, depTotal2] = await contract.deprecations(1, 1);
    expect(depTotal1).to.equal(2n);
    expect(depTotal2).to.equal(2n);
    const deps = [...depPage1, ...depPage2];
    expect(deps.length).to.equal(2);
    expect(deps[0].auditor).to.equal(auditorA.address);
    expect(deps[0].blockNumber).to.equal(dep1.number);
    expect(deps[0].blockTime).to.equal(dep1.time);
    expect(deps[0].reason).to.equal("first deprecation");
    expect(deps[1].auditor).to.equal(auditorA.address);
    expect(deps[1].blockNumber).to.equal(dep2.number);
    expect(deps[1].blockTime).to.equal(dep2.time);
    expect(deps[1].reason).to.equal("second deprecation");

    // The reports by auditor are complete across both cycles,
    // and each measurement still finds its report.
    const [byAuditor, byAuditorTotal] = await contract.auditReportsByAuditor(auditorA.address, 0, 10);
    expect(byAuditorTotal).to.equal(2n);
    expect(byAuditor.length).to.equal(2);
    expect(byAuditor[0].reportUrl).to.equal("https://a.example/r1.pdf");
    expect(byAuditor[1].reportUrl).to.equal("https://a.example/r2.pdf");
    expect((await contract.auditReports(M(2), 0, 10))[0][0].auditor).to.equal(auditorA.address);
  });

  it("the passkey deprecates an auditor through executeWithPasskey", async function () {
    await contract.addAuditor(auditorA.address);
    const data = contract.interface.encodeFunctionData("deprecateAuditor", [
      auditorA.address,
      "via passkey",
    ]);
    await expect(passkeyCall(contract, relayer, authenticator, data))
      .to.emit(contract, "AuditorDeprecated")
      .withArgs(auditorA.address, "via passkey");
    expect((await contract.auditors(0, 10))[0]).to.deep.equal([]);
    const [deps] = await contract.deprecations(0, 10);
    expect(deps.length).to.equal(1);
    expect(deps[0].reason).to.equal("via passkey");
  });

  it("one measurement carries many reports: several auditors, and repeats by one auditor, all coexist", async function () {
    await contract.addAuditor(auditorA.address);
    await contract.addAuditor(auditorB.address);
    // Two different auditors file on the same measurement,
    // and one of them files a second report on it later.
    // Nothing overwrites: the by-measurement read returns all
    // three, each with its own auditor, URL, hash and filing
    // block and time.
    const first = await txBlock(
      contract.connect(auditorA).addAuditReport(M(7), "https://a.example/m7-first.pdf", REPORT_HASH(0xc1))
    );
    const second = await txBlock(
      contract.connect(auditorB).addAuditReport(M(7), "https://b.example/m7.pdf", REPORT_HASH(0xc2))
    );
    const third = await txBlock(
      contract.connect(auditorA).addAuditReport(M(7), "https://a.example/m7-second.pdf", REPORT_HASH(0xc3))
    );

    // The three reports are read back through pages: a first
    // page of two and a second of one, each carrying the
    // total of three.
    const [repPage1, repTotal1] = await contract.auditReports(M(7), 0, 2);
    const [repPage2, repTotal2] = await contract.auditReports(M(7), 2, 2);
    expect(repTotal1).to.equal(3n);
    expect(repTotal2).to.equal(3n);
    expect(repPage1.length).to.equal(2);
    expect(repPage2.length).to.equal(1);
    const reports = [...repPage1, ...repPage2];
    expect(reports.length).to.equal(3);
    expect(reports[0].auditor).to.equal(auditorA.address);
    expect(reports[0].reportUrl).to.equal("https://a.example/m7-first.pdf");
    expect(reports[0].reportHash).to.equal(REPORT_HASH(0xc1));
    expect(reports[0].blockNumber).to.equal(first.number);
    expect(reports[0].blockTime).to.equal(first.time);
    expect(reports[1].auditor).to.equal(auditorB.address);
    expect(reports[1].reportUrl).to.equal("https://b.example/m7.pdf");
    expect(reports[1].reportHash).to.equal(REPORT_HASH(0xc2));
    expect(reports[1].blockNumber).to.equal(second.number);
    expect(reports[1].blockTime).to.equal(second.time);
    expect(reports[2].auditor).to.equal(auditorA.address);
    expect(reports[2].reportUrl).to.equal("https://a.example/m7-second.pdf");
    expect(reports[2].reportHash).to.equal(REPORT_HASH(0xc3));
    expect(reports[2].blockNumber).to.equal(third.number);
    expect(reports[2].blockTime).to.equal(third.time);
    for (const r of reports) {
      expect(r.measurement).to.equal(M(7));
    }
    // Each auditor's own history holds exactly its filings.
    const [aReports, aTotal] = await contract.auditReportsByAuditor(auditorA.address, 0, 10);
    expect(aTotal).to.equal(2n);
    expect(aReports.map((r) => r.reportUrl)).to.deep.equal([
      "https://a.example/m7-first.pdf",
      "https://a.example/m7-second.pdf",
    ]);
    const [bReports, bTotal] = await contract.auditReportsByAuditor(auditorB.address, 0, 10);
    expect(bTotal).to.equal(1n);
    expect(bReports[0].reportUrl).to.equal("https://b.example/m7.pdf");
  });

  it("reports by auditor are read by pages, each page carrying the total", async function () {
    await contract.addAuditor(auditorA.address);
    // Seven reports under one auditor: more than one page at
    // a page size of three.
    for (let i = 0; i < 7; i++) {
      await contract
        .connect(auditorA)
        .addAuditReport(M(0x100 + i), `https://a.example/p${i}.pdf`, REPORT_HASH(0xb0 + i));
    }
    const urls = (page) => page.map((r) => r.reportUrl);

    const [page1, total1] = await contract.auditReportsByAuditor(auditorA.address, 0, 3);
    expect(total1).to.equal(7n);
    expect(urls(page1)).to.deep.equal([
      "https://a.example/p0.pdf",
      "https://a.example/p1.pdf",
      "https://a.example/p2.pdf",
    ]);

    const [page2, total2] = await contract.auditReportsByAuditor(auditorA.address, 3, 3);
    expect(total2).to.equal(7n);
    expect(urls(page2)).to.deep.equal([
      "https://a.example/p3.pdf",
      "https://a.example/p4.pdf",
      "https://a.example/p5.pdf",
    ]);

    // The last page is short; the total is unchanged.
    const [page3, total3] = await contract.auditReportsByAuditor(auditorA.address, 6, 3);
    expect(total3).to.equal(7n);
    expect(urls(page3)).to.deep.equal(["https://a.example/p6.pdf"]);
    expect(page3[0].measurement).to.equal(M(0x106));
    expect(page3[0].auditor).to.equal(auditorA.address);

    // A page starting at the total is empty, with the total
    // still reported; a limit past the end returns the rest.
    const [pastEnd, totalPast] = await contract.auditReportsByAuditor(auditorA.address, 7, 3);
    expect(totalPast).to.equal(7n);
    expect(pastEnd).to.deep.equal([]);
    const [all, totalAll] = await contract.auditReportsByAuditor(auditorA.address, 0, 100);
    expect(totalAll).to.equal(7n);
    expect(all.length).to.equal(7);

    // Another auditor's history is independent and empty.
    const [none, totalNone] = await contract.auditReportsByAuditor(auditorB.address, 0, 3);
    expect(totalNone).to.equal(0n);
    expect(none).to.deep.equal([]);
  });
});
