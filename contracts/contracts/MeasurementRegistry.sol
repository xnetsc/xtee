// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {P256} from "@openzeppelin/contracts/utils/cryptography/P256.sol";

/// @title MeasurementRegistry
/// @notice Trust anchor for the rqlite RA-TLS deployment. Stores the
/// measurements that RA-TLS peer policies are decided against:
///
/// - node measurements: the single measurement list of the combined
///   node (database and HTTP service in one enclave). Nodes check
///   each other against this list, and app clients check the node
///   they establish a session with against the same list;
/// - one upgrade target measurement: during a node upgrade, the
///   single new measurement allowed to connect to the old nodes for
///   full data synchronisation only. Zero means no upgrade in
///   progress.
///
/// Authority model:
/// - the owner key is a cold key. It can perform every operation,
///   including replacing the passkey.
/// - the passkey is a P-256 key. Daily list management is done by
///   presenting a passkey signature to executeWithPasskey. The
///   passkey cannot replace itself and cannot change the owner.
contract MeasurementRegistry {
    address public owner;
    uint256 public passkeyX;
    uint256 public passkeyY;
    bool public passkeySet;
    uint256 public passkeyNonce;

    bytes32 public upgradeTarget;

    // Contract migration: when successor is set, readers follow it to
    // the new contract and take the new contract as authoritative.
    // Set by the owner only.
    address public successor;

    // Configuration version. It increases on every configuration
    // change (setConfig, setSuccessor) and never decreases. The
    // version is one continuous sequence across a migration chain:
    // a successor contract is deployed with the predecessor's
    // current version as its initial version (see the constructor),
    // so the sequence continues across contracts instead of
    // restarting at zero on each one. Readers adopt a resolved
    // configuration only if its version is at least the highest
    // they have ever seen, which prevents configuration rollback.
    uint256 public configVersion;

    // Deployment configuration held by the contract itself (RPC
    // endpoints, chain id, and similar). Once a reader has read the
    // contract, values here override its manifest and environment
    // configuration, and the reader persists them to its local
    // configuration cache file.
    mapping(bytes32 => bytes) private _config;

    bytes32[] private _nodeList;
    mapping(bytes32 => bool) public isNodeMeasurement;
    mapping(bytes32 => uint256) private _nodeIndex;

    bool private _passkeyCall;

    event OwnerChanged(address indexed newOwner);
    event PasskeyChanged();
    event NodeMeasurementsAdded(bytes32[] measurements);
    event NodeMeasurementsRemoved(bytes32[] measurements);
    event UpgradeTargetSet(bytes32 measurement);
    event UpgradeTargetCleared();
    event SuccessorSet(address indexed successor);
    event ConfigSet(bytes32 indexed key);

    /// @param initialConfigVersion The configuration version this
    /// deployment starts from. A first deployment passes 0. A
    /// successor deployment passes the predecessor's current
    /// configVersion, so the version sequence continues across the
    /// migration chain.
    constructor(uint256 initialConfigVersion) {
        owner = msg.sender;
        configVersion = initialConfigVersion;
    }

    modifier onlyOwner() {
        require(msg.sender == owner, "only owner");
        _;
    }

    modifier onlyManager() {
        require(msg.sender == owner || _passkeyCall, "only owner or passkey");
        _;
    }

    // ----- owner and passkey administration -----

    function transferOwnership(address newOwner) external onlyOwner {
        require(newOwner != address(0), "zero address");
        owner = newOwner;
        emit OwnerChanged(newOwner);
    }

    /// @notice Replace the passkey. Owner only; the passkey itself
    /// cannot do this, not even through executeWithPasskey.
    function setPasskey(uint256 x, uint256 y) external onlyOwner {
        passkeyX = x;
        passkeyY = y;
        passkeySet = true;
        emit PasskeyChanged();
    }

    function clearPasskey() external onlyOwner {
        passkeyX = 0;
        passkeyY = 0;
        passkeySet = false;
        emit PasskeyChanged();
    }

    /// @notice Execute one management call authorised by the passkey.
    /// The signature is a P-256 signature over
    /// keccak256(abi.encode(chainid, this contract, nonce, data)),
    /// where data is the full calldata of the management function.
    /// The nonce is single-use and strictly increasing.
    function executeWithPasskey(bytes calldata data, uint256 nonce, bytes calldata signature)
        external
        returns (bytes memory)
    {
        require(passkeySet, "no passkey");
        require(nonce == passkeyNonce, "bad nonce");
        require(signature.length == 64, "bad signature length");
        bytes32 digest = keccak256(abi.encode(block.chainid, address(this), nonce, data));
        bytes32 r = bytes32(signature[:32]);
        bytes32 s = bytes32(signature[32:]);
        require(
            P256.verify(digest, r, s, bytes32(passkeyX), bytes32(passkeyY)),
            "bad passkey signature"
        );
        passkeyNonce = nonce + 1;
        _passkeyCall = true;
        (bool ok, bytes memory ret) = address(this).call(data);
        _passkeyCall = false;
        if (!ok) {
            assembly {
                revert(add(ret, 32), mload(ret))
            }
        }
        return ret;
    }

    // ----- node measurements -----

    function addNodeMeasurements(bytes32[] calldata ms) external onlyManager {
        for (uint256 i = 0; i < ms.length; i++) {
            bytes32 m = ms[i];
            require(m != bytes32(0), "zero measurement");
            if (!isNodeMeasurement[m]) {
                isNodeMeasurement[m] = true;
                _nodeIndex[m] = _nodeList.length;
                _nodeList.push(m);
            }
        }
        emit NodeMeasurementsAdded(ms);
    }

    function removeNodeMeasurements(bytes32[] calldata ms) external onlyManager {
        for (uint256 i = 0; i < ms.length; i++) {
            bytes32 m = ms[i];
            if (isNodeMeasurement[m]) {
                uint256 idx = _nodeIndex[m];
                bytes32 last = _nodeList[_nodeList.length - 1];
                _nodeList[idx] = last;
                _nodeIndex[last] = idx;
                _nodeList.pop();
                delete isNodeMeasurement[m];
                delete _nodeIndex[m];
            }
        }
        emit NodeMeasurementsRemoved(ms);
    }

    function nodeMeasurements() external view returns (bytes32[] memory) {
        return _nodeList;
    }

    // ----- upgrade target -----

    function setUpgradeTarget(bytes32 m) external onlyManager {
        require(m != bytes32(0), "zero measurement");
        upgradeTarget = m;
        emit UpgradeTargetSet(m);
    }

    function clearUpgradeTarget() external onlyManager {
        upgradeTarget = bytes32(0);
        emit UpgradeTargetCleared();
    }

    // ----- migration and contract-held configuration -----

    /// @notice Point readers at a successor contract. Owner only:
    /// replacing the trust anchor is not a daily operation.
    function setSuccessor(address newSuccessor) external onlyOwner {
        successor = newSuccessor;
        configVersion += 1;
        emit SuccessorSet(newSuccessor);
    }

    /// @notice Set configuration entries. Keys are hashes of dotted
    /// names, for example keccak256("ratls.config.rpc"). Values are
    /// opaque bytes; readers interpret the entries they know.
    function setConfig(bytes32[] calldata keys, bytes[] calldata values) external onlyManager {
        require(keys.length == values.length, "length mismatch");
        for (uint256 i = 0; i < keys.length; i++) {
            _config[keys[i]] = values[i];
            emit ConfigSet(keys[i]);
        }
        configVersion += 1;
    }

    function getConfig(bytes32 key) external view returns (bytes memory) {
        return _config[key];
    }
}
