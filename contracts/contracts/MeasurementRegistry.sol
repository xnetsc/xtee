// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {P256} from "@openzeppelin/contracts/utils/cryptography/P256.sol";
import {WebAuthn} from "@openzeppelin/contracts/utils/cryptography/WebAuthn.sol";

/// @title MeasurementRegistry
/// @notice Trust anchor for the rqlite RA-TLS deployment. Stores the
/// measurements that RA-TLS peer policies are decided against:
///
/// - node measurements: the single measurement list of the combined
///   node (database and HTTP service in one enclave). Nodes check
///   each other against this list, and app clients check the node
///   they establish a session with against the same list;
/// - upgrade pairs: the upgrade correspondence, stored as pairs
///   of measurements. A pair names one cluster's current
///   measurement and the measurement that succeeds it during an
///   upgrade; the successor measurement may connect to the
///   current nodes for full data synchronisation only. The
///   correspondence is one-to-one in both directions and is
///   stored as pairs because it cannot be derived from two
///   separate lists: the node list alone does not say which
///   measurement succeeds which.
/// - login keys: the public-key login registrations for
///   deployments without an OAuth provider, keyed by the
///   SHA-256 hash of the login public key (over the key's own
///   bytes). Under each hash the contract records the key's type
///   and the session key-negotiation types the key may use, both
///   named in the TLS parameter style. Gateways authenticate a
///   client by hashing the public key it presents, reading the
///   record under that hash, and verifying the key's signature
///   on a one-time challenge. The public key itself never enters
///   the contract, and no private key is ever recorded anywhere
///   in this system.
/// - audit reports: reports filed by registered audit
///   institutions against specific node measurements. An
///   auditor is a wallet address the manager class (the owner,
///   or the passkey through executeWithPasskey) places on the
///   active auditor list; while active it maintains its own
///   public profile and files reports, each naming the
///   measurement it covers, the report's URL and the report
///   file's hash. Deprecating an auditor removes it from the
///   active list and appends a permanent record of the
///   deprecation, with its reason, to the deprecation history;
///   joining (first registration and every reactivation alike)
///   appends to a parallel join history. Both histories are
///   append-only, allow the same address many times, and are
///   written by the contract itself inside the entry points
///   that cause them; no history field is ever a caller
///   parameter. Reports are never deleted: a deprecated
///   auditor's reports stay readable, by measurement and by
///   the filing auditor's address, alongside the auditor's
///   current status. The reports by auditor form the third
///   history table, an append-only list indexed by the
///   auditor's wallet address. Every list read of the
///   registry (the active auditor list, both histories, the
///   reports by measurement and the reports by auditor) is
///   paginated in the same shape: a read takes an offset and
///   a limit and returns that page of records together with
///   the list's total count.
///
/// Authority model:
/// - the owner key is a cold key. It can perform every operation,
///   including replacing the passkey.
/// - the passkey is a P-256 key. Daily list management is done by
///   presenting a WebAuthn assertion for that key to
///   executeWithPasskey. The
///   passkey cannot replace itself and cannot change the owner.
contract MeasurementRegistry {
    address public owner;
    uint256 public passkeyX;
    uint256 public passkeyY;
    bool public passkeySet;

    // Used passkey nonces, recorded per key generation. A
    // nonce is a random value the caller generates off-chain
    // and submits with the call; it is bound into the
    // assertion's challenge digest like the other call
    // parameters, checked against this record and marked used
    // on every successful executeWithPasskey, so a nonce can
    // never authorise two calls. setPasskey, clearPasskey and
    // transferOwnership advance the generation, so a freshly
    // registered key starts from a clean record.
    uint256 private _passkeyGeneration;
    mapping(uint256 => mapping(uint256 => bool)) private _usedPasskeyNonces;

    // Contract migration: when successor is set, readers follow it to
    // the new contract and take the new contract as authoritative.
    // Set by the owner only.
    address public successor;

    // Configuration version. It increases on every configuration
    // change — setConfig, setSuccessor, the node list changes
    // (addNodeMeasurements, removeNodeMeasurements), the upgrade
    // target changes (addUpgradePairs, removeUpgradePairs), the
    // passkey changes (setPasskey, clearPasskey) and the login key
    // changes (setLoginKeys, removeLoginKeys) — and never
    // decreases. Every state a reader's configuration identity
    // covers is behind this counter, so a version increase is
    // what tells readers any of it changed. The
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

    // The upgrade correspondence, stored as pairs in the same
    // shape as the node list: the list holds the pairs' current
    // (old) measurements, _pairTarget maps each old measurement
    // to the new measurement that succeeds it, _pairSource is
    // the reverse map (so the pairing is one-to-one in both
    // directions and either side can be read from the other),
    // and _pairIndex is the bookkeeping for removal.
    bytes32[] private _pairOlds;
    mapping(bytes32 => bytes32) private _pairTarget;
    mapping(bytes32 => bytes32) private _pairSource;
    mapping(bytes32 => uint256) private _pairIndex;

    // One public-key login registration, stored under the
    // SHA-256 hash of the login public key's own bytes — the
    // only form in which the key is ever recorded. keyType names
    // the key's type and kemTypes lists every session
    // key-negotiation type the key may use; both are named in
    // the TLS parameter style (for example "ed25519" and
    // "X25519MLKEM768"), the one vocabulary the registration, the login
    // request and the gateway's checks all share. A login may
    // use only a listed negotiation type.
    struct LoginKey {
        string keyType;
        string[] kemTypes;
    }

    mapping(bytes32 => LoginKey) private _loginKeys;

    // One registered audit institution. The profile (name,
    // description, website, contact) is written by the
    // auditor's own wallet and only while the auditor is
    // active; contact is a single free-text field, with no
    // type split. joinedBlock and joinedAt are the block the
    // auditor most recently joined in and its time, taken by
    // the contract itself at that moment, never supplied by a
    // caller; a reactivation refreshes them. The profile and
    // the joined record are kept after deprecation, so a
    // deprecated auditor still reads with its identity and its
    // status.
    struct Auditor {
        bool registered;
        bool active;
        uint256 joinedBlock;
        uint256 joinedAt;
        string name;
        string description;
        string website;
        string contact;
    }

    // One entry of the deprecation history: the auditor, the
    // block the deprecation happened in and its time (both
    // taken by the contract itself), and the reason the
    // manager gave. The history is append-only and holds the
    // same address once per deprecation, so an institution
    // deprecated more than once has its complete history here.
    struct Deprecation {
        address auditor;
        uint256 blockNumber;
        uint256 blockTime;
        string reason;
    }

    // One entry of the join history: the auditor and the block
    // it joined in, with its time, both taken by the contract
    // itself inside addAuditor. Append-only, one entry per
    // join (first registration and every reactivation alike),
    // so it stands parallel to the deprecation history.
    struct JoinRecord {
        address auditor;
        uint256 blockNumber;
        uint256 blockTime;
    }

    // One audit report, filed by an active auditor against the
    // measurement it covers: the report's URL and the report
    // file's hash, with the block the report was filed in and
    // its time, taken by the contract itself. Reports are
    // never deleted.
    struct AuditReport {
        address auditor;
        bytes32 measurement;
        string reportUrl;
        bytes32 reportHash;
        uint256 blockNumber;
        uint256 blockTime;
    }

    address[] private _auditorList;
    mapping(address => uint256) private _auditorIndex;
    mapping(address => Auditor) private _auditors;
    Deprecation[] private _deprecations;
    JoinRecord[] private _joinHistory;
    AuditReport[] private _reports;
    mapping(bytes32 => uint256[]) private _reportIdxByMeasurement;
    mapping(address => uint256[]) private _reportIdxByAuditor;

    bool private _passkeyCall;

    event OwnerChanged(address indexed newOwner);
    event PasskeyChanged();
    event NodeMeasurementsAdded(bytes32[] measurements);
    event NodeMeasurementsRemoved(bytes32[] measurements);
    event LoginKeysSet(bytes32[] pubKeyHashes);
    event LoginKeysRemoved(bytes32[] pubKeyHashes);
    event AuditorAdded(address indexed auditor);
    event AuditorDeprecated(address indexed auditor, string reason);
    event AuditorProfileSet(address indexed auditor);
    event AuditReportFiled(bytes32 indexed measurement, address indexed auditor, bytes32 reportHash);
    event UpgradePairsAdded(bytes32[] olds, bytes32[] news);
    event UpgradePairsRemoved(bytes32[] olds);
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
        // The passkey was authorised by the previous owner; it
        // does not carry over to the new one.
        passkeyX = 0;
        passkeyY = 0;
        passkeySet = false;
        _passkeyGeneration += 1;
        emit OwnerChanged(newOwner);
        emit PasskeyChanged();
    }

    // P-256 field prime and curve coefficient b; the curve
    // equation is y^2 = x^3 - 3x + b (mod p). OpenZeppelin's P256
    // exposes verification but no point-validity check, so
    // setPasskey validates the point directly.
    uint256 private constant P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF;
    uint256 private constant P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B;

    function _requireValidP256Point(uint256 x, uint256 y) internal pure {
        require(x < P256_P && y < P256_P, "passkey point out of field");
        uint256 lhs = mulmod(y, y, P256_P);
        uint256 x3 = mulmod(mulmod(x, x, P256_P), x, P256_P);
        uint256 rhs = addmod(addmod(x3, P256_B, P256_P), P256_P - mulmod(3, x, P256_P), P256_P);
        require(lhs == rhs, "passkey point not on curve");
    }

    /// @notice Replace the passkey. Owner only; the passkey itself
    /// cannot do this, not even through executeWithPasskey. The
    /// coordinates must form a valid P-256 point, and replacing
    /// the key restarts its used-nonce record: nonces consumed
    /// under the previous key do not carry over to the new one.
    function setPasskey(uint256 x, uint256 y) external onlyOwner {
        _requireValidP256Point(x, y);
        passkeyX = x;
        passkeyY = y;
        passkeySet = true;
        _passkeyGeneration += 1;
        configVersion += 1;
        emit PasskeyChanged();
    }

    function clearPasskey() external onlyOwner {
        passkeyX = 0;
        passkeyY = 0;
        passkeySet = false;
        _passkeyGeneration += 1;
        configVersion += 1;
        emit PasskeyChanged();
    }

    /// @notice Execute one management call authorised by the passkey.
    /// The passkey authorises the call with a WebAuthn assertion
    /// (a webauthn.get authentication assertion). The nonce is a
    /// random value the caller generates off-chain and submits
    /// with the call; everything before this function is
    /// off-chain (the caller generates the nonce, builds the
    /// standard WebAuthn input around it and obtains the
    /// assertion without touching the chain). The contract
    /// computes the binding digest
    /// keccak256(abi.encode(chainid, this contract, nonce, data)),
    /// where data is the full calldata of the management
    /// function, and requires the assertion to carry that digest
    /// as its challenge: the nonce, like every other call
    /// parameter, stays inside the signature's protection, and
    /// the challenge check covers it. OpenZeppelin's WebAuthn
    /// verification extracts the challenge from the assertion's
    /// clientDataJSON and compares it, checks the assertion
    /// type and the user-presence flag, and verifies the P-256
    /// signature over the standard WebAuthn message
    /// (authenticatorData concatenated with the SHA-256 hash of
    /// clientDataJSON) against the registered passkey. On
    /// success the nonce is marked used, so neither the same
    /// assertion nor a fresh one over the same nonce can
    /// authorise a second call.
    function executeWithPasskey(
        bytes calldata data,
        uint256 nonce,
        WebAuthn.WebAuthnAuth calldata auth
    ) external returns (bytes memory) {
        require(passkeySet, "no passkey");
        require(!_usedPasskeyNonces[_passkeyGeneration][nonce], "nonce already used");
        bytes32 digest = keccak256(abi.encode(block.chainid, address(this), nonce, data));
        require(
            WebAuthn.verify(
                abi.encodePacked(digest),
                auth,
                bytes32(passkeyX),
                bytes32(passkeyY),
                false
            ),
            "bad passkey signature"
        );
        _usedPasskeyNonces[_passkeyGeneration][nonce] = true;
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
        configVersion += 1;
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
        configVersion += 1;
        emit NodeMeasurementsRemoved(ms);
    }

    function nodeMeasurements() external view returns (bytes32[] memory) {
        return _nodeList;
    }

    // ----- login keys -----

    /// @notice Register or replace login keys, one entry per
    /// public key across the three arrays, each entry keyed by
    /// the SHA-256 hash of the key's own bytes. Under the hash
    /// the record carries the key's type and the full list of
    /// session key-negotiation types the key may use: every type
    /// the key supports is recorded, and a login presenting a
    /// type outside the recorded list is refused.
    /// Re-registering a hash replaces its record whole.
    function setLoginKeys(
        bytes32[] calldata pubKeyHashes,
        string[] calldata keyTypes,
        string[][] calldata kemTypes
    ) external onlyManager {
        require(
            pubKeyHashes.length == keyTypes.length && pubKeyHashes.length == kemTypes.length,
            "length mismatch"
        );
        for (uint256 i = 0; i < pubKeyHashes.length; i++) {
            require(pubKeyHashes[i] != bytes32(0), "zero pubkey hash");
            require(bytes(keyTypes[i]).length != 0, "empty key type");
            require(kemTypes[i].length != 0, "no kem types");
            for (uint256 j = 0; j < kemTypes[i].length; j++) {
                require(bytes(kemTypes[i][j]).length != 0, "empty kem type");
            }
            LoginKey storage k = _loginKeys[pubKeyHashes[i]];
            k.keyType = keyTypes[i];
            delete k.kemTypes;
            for (uint256 j = 0; j < kemTypes[i].length; j++) {
                k.kemTypes.push(kemTypes[i][j]);
            }
        }
        configVersion += 1;
        emit LoginKeysSet(pubKeyHashes);
    }

    /// @notice Remove the login keys under the named public key
    /// hashes. Removing a hash that has no registration is a
    /// no-op.
    function removeLoginKeys(bytes32[] calldata pubKeyHashes) external onlyManager {
        for (uint256 i = 0; i < pubKeyHashes.length; i++) {
            delete _loginKeys[pubKeyHashes[i]];
        }
        configVersion += 1;
        emit LoginKeysRemoved(pubKeyHashes);
    }

    /// @notice Read the login key registration under one public
    /// key hash. A hash without a registration reads as an empty
    /// key type and an empty list.
    function getLoginKey(bytes32 pubKeyHash)
        external
        view
        returns (string memory keyType, string[] memory kemTypes)
    {
        LoginKey storage k = _loginKeys[pubKeyHash];
        return (k.keyType, k.kemTypes);
    }

    // ----- auditors and audit reports -----

    /// @notice Place an address on the active auditor list.
    /// Manager operation: the owner, or the passkey through
    /// executeWithPasskey. The contract records the join
    /// itself: the joined block and its time are this block,
    /// never caller parameters, and the same moment appends
    /// the join to the join history. Registering an address
    /// that is already active is refused, so the history holds
    /// one entry per actual join. Re-adding a deprecated
    /// auditor reactivates it, refreshing its joined block and
    /// time and appending a further join entry; its profile
    /// and its filed reports are as it left them.
    function addAuditor(address auditor) external onlyManager {
        require(auditor != address(0), "zero address");
        Auditor storage a = _auditors[auditor];
        require(!a.active, "auditor already active");
        a.registered = true;
        a.active = true;
        a.joinedBlock = block.number;
        a.joinedAt = block.timestamp;
        _auditorIndex[auditor] = _auditorList.length;
        _auditorList.push(auditor);
        _joinHistory.push(JoinRecord(auditor, block.number, block.timestamp));
        emit AuditorAdded(auditor);
    }

    /// @notice Remove an auditor from the active list.
    /// Manager operation. The deprecation is appended to the
    /// deprecation history with the block it happens in, its
    /// time (both taken by the contract itself) and the reason
    /// given here; the history is never rewritten, so an
    /// auditor deprecated more than once appears once per
    /// deprecation. Deprecation deletes nothing else: the
    /// auditor's profile, its joined record and every report
    /// it filed stay readable.
    function deprecateAuditor(address auditor, string calldata reason) external onlyManager {
        Auditor storage a = _auditors[auditor];
        require(a.active, "not an active auditor");
        a.active = false;
        uint256 idx = _auditorIndex[auditor];
        address last = _auditorList[_auditorList.length - 1];
        _auditorList[idx] = last;
        _auditorIndex[last] = idx;
        _auditorList.pop();
        delete _auditorIndex[auditor];
        _deprecations.push(Deprecation(auditor, block.number, block.timestamp, reason));
        emit AuditorDeprecated(auditor, reason);
    }

    /// @notice Write the caller's own auditor profile. Only an
    /// active auditor has a profile to write, and the profile
    /// written is always the caller's own: there is no way to
    /// write another auditor's. Contact is one free-text
    /// field: one contact or several, written as the auditor
    /// pleases.
    function setAuditorProfile(
        string calldata name,
        string calldata description,
        string calldata website,
        string calldata contact
    ) external {
        Auditor storage a = _auditors[msg.sender];
        require(a.active, "not an active auditor");
        a.name = name;
        a.description = description;
        a.website = website;
        a.contact = contact;
        emit AuditorProfileSet(msg.sender);
    }

    /// @notice File an audit report against a measurement.
    /// Only an active auditor files, always under its own
    /// address. The report names the measurement it covers,
    /// the report's URL and the report file's hash; the
    /// contract adds the block it is filed in and its time.
    /// Reports are never deleted, and deprecating the auditor
    /// afterwards does not remove them.
    function addAuditReport(bytes32 measurement, string calldata reportUrl, bytes32 reportHash) external {
        require(_auditors[msg.sender].active, "not an active auditor");
        require(measurement != bytes32(0), "zero measurement");
        uint256 idx = _reports.length;
        _reports.push(AuditReport(msg.sender, measurement, reportUrl, reportHash, block.number, block.timestamp));
        _reportIdxByMeasurement[measurement].push(idx);
        _reportIdxByAuditor[msg.sender].push(idx);
        emit AuditReportFiled(measurement, msg.sender, reportHash);
    }

    /// @notice Read one page of the active auditor list.
    /// Public: anyone may read who the registered auditors
    /// are. Like every list read of the auditor registry, it
    /// takes an offset and a limit and returns the page with
    /// the total count.
    function auditors(uint256 offset, uint256 limit) external view returns (address[] memory page, uint256 total) {
        total = _auditorList.length;
        uint256 n = _pageSize(total, offset, limit);
        page = new address[](n);
        for (uint256 i = 0; i < n; i++) {
            page[i] = _auditorList[offset + i];
        }
        return (page, total);
    }

    /// @notice Read one address's auditor record: whether it
    /// is registered at all, whether it is currently active
    /// (a registered address that is not active is deprecated),
    /// its profile and the block and time of its most recent
    /// join. An address that was never registered reads as
    /// unregistered, inactive, with an empty profile and zero
    /// joined values.
    function auditorInfo(address auditor)
        external
        view
        returns (
            bool registered,
            bool active,
            string memory name,
            string memory description,
            string memory website,
            string memory contact,
            uint256 joinedBlock,
            uint256 joinedAt
        )
    {
        Auditor storage a = _auditors[auditor];
        return (a.registered, a.active, a.name, a.description, a.website, a.contact, a.joinedBlock, a.joinedAt);
    }

    /// @notice Read one page of the deprecation history,
    /// oldest first, duplicates included: one entry per
    /// deprecation that ever happened, each with the block it
    /// happened in, its time and the reason recorded for it.
    /// The read takes an offset and a limit and returns the
    /// page with the history's total count.
    function deprecations(uint256 offset, uint256 limit)
        external
        view
        returns (Deprecation[] memory page, uint256 total)
    {
        total = _deprecations.length;
        uint256 n = _pageSize(total, offset, limit);
        page = new Deprecation[](n);
        for (uint256 i = 0; i < n; i++) {
            page[i] = _deprecations[offset + i];
        }
        return (page, total);
    }

    /// @notice Read one page of the join history, oldest first,
    /// duplicates included: one entry per join that ever
    /// happened (first registrations and reactivations alike),
    /// each with the block it happened in and its time. The
    /// read takes an offset and a limit and returns the page
    /// with the history's total count.
    function joinHistory(uint256 offset, uint256 limit)
        external
        view
        returns (JoinRecord[] memory page, uint256 total)
    {
        total = _joinHistory.length;
        uint256 n = _pageSize(total, offset, limit);
        page = new JoinRecord[](n);
        for (uint256 i = 0; i < n; i++) {
            page[i] = _joinHistory[offset + i];
        }
        return (page, total);
    }

    /// @notice Read one page of the audit reports filed
    /// against one measurement, oldest first, each with the
    /// address of the auditor that filed it. One measurement
    /// carries many reports: reports from different auditors,
    /// and repeated reports from one auditor, all coexist and
    /// nothing overwrites. The read takes an offset and a
    /// limit and returns the page with the total count of
    /// reports on the measurement.
    function auditReports(bytes32 measurement, uint256 offset, uint256 limit)
        external
        view
        returns (AuditReport[] memory page, uint256 total)
    {
        return _reportsPage(_reportIdxByMeasurement[measurement], offset, limit);
    }

    /// @notice Read one page of the audit reports one auditor
    /// address has ever filed, oldest first, across
    /// deprecations and reactivations: deprecating an auditor
    /// never removes its reports from this history. The
    /// history is the third of the contract's history tables
    /// (with the join history and the deprecation history),
    /// an append-only list indexed by the filing auditor's
    /// wallet address, and it is read by pages: offset and
    /// limit select the page, and the total count for the
    /// address comes back with it, so a caller can page
    /// through an institution's complete report history. An
    /// offset at or past the total reads as an empty page
    /// with the total still reported.
    function auditReportsByAuditor(address auditor, uint256 offset, uint256 limit)
        external
        view
        returns (AuditReport[] memory page, uint256 total)
    {
        return _reportsPage(_reportIdxByAuditor[auditor], offset, limit);
    }

    // _pageSize is the number of entries a page holds: the
    // entries from offset on, capped at limit, and zero when
    // the offset is at or past the total.
    function _pageSize(uint256 total, uint256 offset, uint256 limit) private pure returns (uint256) {
        if (offset >= total) {
            return 0;
        }
        uint256 n = total - offset;
        if (n > limit) {
            n = limit;
        }
        return n;
    }

    function _reportsPage(uint256[] storage idxs, uint256 offset, uint256 limit)
        private
        view
        returns (AuditReport[] memory page, uint256 total)
    {
        total = idxs.length;
        uint256 n = _pageSize(total, offset, limit);
        page = new AuditReport[](n);
        for (uint256 i = 0; i < n; i++) {
            page[i] = _reports[idxs[offset + i]];
        }
        return (page, total);
    }

    // ----- upgrade pairs -----

    /// @notice Add or replace upgrade pairs, one pair per entry
    /// across the two arrays: olds[i] is a cluster's current
    /// measurement and news[i] is the measurement that succeeds
    /// it. The correspondence is one-to-one in both directions:
    /// re-pairing an old measurement replaces its target (the
    /// replaced target is freed), and a new measurement already
    /// paired to a different old measurement is refused, because
    /// the reverse lookup, which current measurement a successor
    /// belongs to, must have exactly one answer.
    function addUpgradePairs(bytes32[] calldata olds, bytes32[] calldata news) external onlyManager {
        require(olds.length == news.length, "length mismatch");
        for (uint256 i = 0; i < olds.length; i++) {
            bytes32 oldM = olds[i];
            bytes32 newM = news[i];
            require(oldM != bytes32(0) && newM != bytes32(0), "zero measurement");
            bytes32 occupant = _pairSource[newM];
            require(occupant == bytes32(0) || occupant == oldM, "upgrade target already paired");
            bytes32 current = _pairTarget[oldM];
            if (current == bytes32(0)) {
                _pairIndex[oldM] = _pairOlds.length;
                _pairOlds.push(oldM);
            } else if (current != newM) {
                delete _pairSource[current];
            }
            _pairTarget[oldM] = newM;
            _pairSource[newM] = oldM;
        }
        configVersion += 1;
        emit UpgradePairsAdded(olds, news);
    }

    /// @notice Remove the upgrade pairs under the named current
    /// measurements. Removing a measurement that has no pair is
    /// a no-op.
    function removeUpgradePairs(bytes32[] calldata olds) external onlyManager {
        for (uint256 i = 0; i < olds.length; i++) {
            bytes32 oldM = olds[i];
            bytes32 target = _pairTarget[oldM];
            if (target != bytes32(0)) {
                uint256 idx = _pairIndex[oldM];
                bytes32 last = _pairOlds[_pairOlds.length - 1];
                _pairOlds[idx] = last;
                _pairIndex[last] = idx;
                _pairOlds.pop();
                delete _pairTarget[oldM];
                delete _pairSource[target];
                delete _pairIndex[oldM];
            }
        }
        configVersion += 1;
        emit UpgradePairsRemoved(olds);
    }

    /// @notice Read all upgrade pairs: two arrays of equal
    /// length, the current measurements and, at the same index,
    /// the measurement that succeeds each.
    function upgradePairs() external view returns (bytes32[] memory olds, bytes32[] memory news) {
        olds = new bytes32[](_pairOlds.length);
        news = new bytes32[](_pairOlds.length);
        for (uint256 i = 0; i < _pairOlds.length; i++) {
            olds[i] = _pairOlds[i];
            news[i] = _pairTarget[_pairOlds[i]];
        }
        return (olds, news);
    }

    /// @notice Read the measurement that succeeds one current
    /// measurement. A measurement without a pair reads as zero.
    function upgradeTargetOf(bytes32 oldM) external view returns (bytes32) {
        return _pairTarget[oldM];
    }

    // ----- migration and contract-held configuration -----

    /// @notice Point readers at a successor contract. Owner only:
    /// replacing the trust anchor is not a daily operation. The
    /// successor must be a deployed contract: the zero address
    /// and an address without code can never serve a
    /// configuration, and pointing readers at one would strand
    /// them on a dead pointer instead of failing here.
    function setSuccessor(address newSuccessor) external onlyOwner {
        require(newSuccessor != address(0), "zero address");
        require(newSuccessor.code.length > 0, "successor has no code");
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
