// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {P256} from "@openzeppelin/contracts/utils/cryptography/P256.sol";

/// @title MeasurementRegistry
/// @notice Trust anchor for the rqlite RA-TLS deployment. Stores the
/// measurements that RA-TLS peer policies are decided against:
///
/// - database measurements: database enclaves a client may connect to;
/// - client measurements: client enclaves a database node accepts,
///   from two sources with one combined view: entries managed by the
///   owner or the passkey, and entries a client address registered
///   for itself (a client that upgraded replaces its own measurement);
/// - one upgrade target measurement: during a database upgrade, the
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
    // database service.
    mapping(bytes32 => bytes) private _config;

    bytes32[] private _dbList;
    mapping(bytes32 => bool) public isDBMeasurement;
    mapping(bytes32 => uint256) private _dbIndex;

    bytes32[] private _managedClientList;
    mapping(bytes32 => bool) private _isManagedClient;
    mapping(bytes32 => uint256) private _managedClientIndex;

    // Client self-registration: an Ethereum address owns one client
    // measurement at a time.
    mapping(address => bytes32) public clientMeasurementOf;
    mapping(bytes32 => address) public clientOwnerOf;
    bytes32[] private _selfClientList;
    mapping(bytes32 => uint256) private _selfClientIndex;

    bool private _passkeyCall;

    event OwnerChanged(address indexed newOwner);
    event PasskeyChanged();
    event DBMeasurementsAdded(bytes32[] measurements);
    event DBMeasurementsRemoved(bytes32[] measurements);
    event ClientMeasurementsAdded(bytes32[] measurements);
    event ClientMeasurementsRemoved(bytes32[] measurements);
    event ClientRegistered(address indexed client, bytes32 measurement);
    event ClientMeasurementUpdated(address indexed client, bytes32 oldMeasurement, bytes32 newMeasurement);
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

    // ----- database measurements -----

    function addDBMeasurements(bytes32[] calldata ms) external onlyManager {
        for (uint256 i = 0; i < ms.length; i++) {
            bytes32 m = ms[i];
            require(m != bytes32(0), "zero measurement");
            if (!isDBMeasurement[m]) {
                isDBMeasurement[m] = true;
                _dbIndex[m] = _dbList.length;
                _dbList.push(m);
            }
        }
        emit DBMeasurementsAdded(ms);
    }

    function removeDBMeasurements(bytes32[] calldata ms) external onlyManager {
        for (uint256 i = 0; i < ms.length; i++) {
            bytes32 m = ms[i];
            if (isDBMeasurement[m]) {
                uint256 idx = _dbIndex[m];
                bytes32 last = _dbList[_dbList.length - 1];
                _dbList[idx] = last;
                _dbIndex[last] = idx;
                _dbList.pop();
                delete isDBMeasurement[m];
                delete _dbIndex[m];
            }
        }
        emit DBMeasurementsRemoved(ms);
    }

    function dbMeasurements() external view returns (bytes32[] memory) {
        return _dbList;
    }

    // ----- managed client measurements -----

    function addClientMeasurements(bytes32[] calldata ms) external onlyManager {
        for (uint256 i = 0; i < ms.length; i++) {
            bytes32 m = ms[i];
            require(m != bytes32(0), "zero measurement");
            if (!_isManagedClient[m]) {
                _isManagedClient[m] = true;
                _managedClientIndex[m] = _managedClientList.length;
                _managedClientList.push(m);
            }
        }
        emit ClientMeasurementsAdded(ms);
    }

    function removeClientMeasurements(bytes32[] calldata ms) external onlyManager {
        for (uint256 i = 0; i < ms.length; i++) {
            bytes32 m = ms[i];
            if (_isManagedClient[m]) {
                uint256 idx = _managedClientIndex[m];
                bytes32 last = _managedClientList[_managedClientList.length - 1];
                _managedClientList[idx] = last;
                _managedClientIndex[last] = idx;
                _managedClientList.pop();
                delete _isManagedClient[m];
                delete _managedClientIndex[m];
            }
        }
        emit ClientMeasurementsRemoved(ms);
    }

    /// @notice A measurement is an accepted client if it is in the
    /// managed list or registered by a client address for itself.
    function isClientMeasurement(bytes32 m) public view returns (bool) {
        return _isManagedClient[m] || clientOwnerOf[m] != address(0);
    }

    function clientMeasurements() external view returns (bytes32[] memory out) {
        uint256 n = _managedClientList.length;
        uint256 k = _selfClientList.length;
        out = new bytes32[](n + k);
        for (uint256 i = 0; i < n; i++) {
            out[i] = _managedClientList[i];
        }
        for (uint256 j = 0; j < k; j++) {
            out[n + j] = _selfClientList[j];
        }
    }

    // ----- client self-registration -----

    /// @notice Register the caller's own client measurement. A client
    /// address owns exactly one measurement at a time.
    function registerClient(bytes32 m) external {
        require(m != bytes32(0), "zero measurement");
        require(clientMeasurementOf[msg.sender] == bytes32(0), "already registered");
        require(clientOwnerOf[m] == address(0), "measurement taken");
        require(!_isManagedClient[m], "measurement managed");
        clientMeasurementOf[msg.sender] = m;
        clientOwnerOf[m] = msg.sender;
        _selfClientIndex[m] = _selfClientList.length;
        _selfClientList.push(m);
        emit ClientRegistered(msg.sender, m);
    }

    /// @notice Replace the caller's own client measurement, the write
    /// a client performs on itself after it has been upgraded.
    function updateMyClientMeasurement(bytes32 newM) external {
        bytes32 oldM = clientMeasurementOf[msg.sender];
        require(oldM != bytes32(0), "not registered");
        require(newM != bytes32(0), "zero measurement");
        require(clientOwnerOf[newM] == address(0), "measurement taken");
        require(!_isManagedClient[newM], "measurement managed");
        uint256 idx = _selfClientIndex[oldM];
        _selfClientList[idx] = newM;
        _selfClientIndex[newM] = idx;
        delete _selfClientIndex[oldM];
        delete clientOwnerOf[oldM];
        clientOwnerOf[newM] = msg.sender;
        clientMeasurementOf[msg.sender] = newM;
        emit ClientMeasurementUpdated(msg.sender, oldM, newM);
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
