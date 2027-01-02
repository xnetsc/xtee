// Command contract-calls renders the MeasurementRegistry
// contract's deployment payload and its post-deployment setup
// calls as JSON, for the operator to sign and broadcast with
// their own wallet. No build step holds a private key: this tool
// only encodes unsigned payloads.
//
// Every payload is annotated for human review: alongside the
// hex, each document states the target contract, the function
// being called with its full signature, a plain-language
// description of what the call does, and the decoded parameters
// in readable form. The annotations are rendered from the same
// values that were encoded, never written separately.
//
// Subcommands:
//
//	deploy  Read a compiled MeasurementRegistry artifact and
//	        print the contract-creation payload: the deployment
//	        bytecode with the ABI-encoded constructor argument
//	        (the initial configuration version) appended, plus
//	        the plain bytecode and the argument value as separate
//	        fields so the payload can be inspected before use.
//	        Broadcasting the payload as a contract-creation
//	        transaction deploys the registry.
//
//	calls   Print the ordered setup calls for a finalized
//	        deployment: register the finalized node measurements
//	        in the contract's node list, then write the
//	        deployment configuration entries, each call as the
//	        {to, value, data} of one transaction. These are
//	        exactly the calls the setup action of
//	        contracts/scripts/admin.js performs; the operator
//	        broadcasts them in order with the contract owner's
//	        key (or, once set, through the passkey).
//
//	login-keys
//	        Print the calls that register or remove public-key
//	        login keys in the contract: the registrations a
//	        deployment without an OAuth provider authenticates
//	        its clients against, each keyed by the SHA-256 hash
//	        of the login public key's own bytes and carrying the
//	        key's type and the session key-negotiation types the
//	        key may use. The operator broadcasts them with the
//	        contract owner's key (or, once set, through the
//	        passkey), like every management call.
//
//	auditors
//	        Print the calls of the contract's auditor registry:
//	        placing addresses on the active auditor list and
//	        deprecating auditors (management calls, broadcast
//	        with the contract owner's key or through the
//	        passkey), an auditor writing its own public profile
//	        and an auditor filing audit reports against
//	        measurements (broadcast from the auditor's own
//	        wallet, and accepted only while it is active).
//
//	audit-read
//	        Read the auditor registry back from a deployed
//	        contract over RPC: the active auditor list, one
//	        auditor's record, the deprecation history, the join
//	        history, the reports on a measurement and the
//	        reports one auditor has filed. Every list read is
//	        paginated: --offset and --limit select the page,
//	        and the result carries the list's total count.
//
// The build runs this tool inside the image build (see
// docker/Dockerfile): deploy on every build, calls during
// finalize, and only when finalize was given a real contract
// address.
package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"math/big"
	"os"
	"sort"
	"strings"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"

	"github.com/rqlite/rqlite/v10/internal/ratls"
	"github.com/rqlite/rqlite/v10/internal/registry"
)

// registryABI is the deployment and setup surface of
// MeasurementRegistry used by this tool. It must match
// contracts/contracts/MeasurementRegistry.sol.
const registryABI = `[
  {"type":"constructor","stateMutability":"nonpayable","inputs":[{"name":"initialConfigVersion","type":"uint256"}]},
  {"type":"function","name":"addNodeMeasurements","stateMutability":"nonpayable","inputs":[{"name":"ms","type":"bytes32[]"}],"outputs":[]},
  {"type":"function","name":"setConfig","stateMutability":"nonpayable","inputs":[{"name":"keys","type":"bytes32[]"},{"name":"values","type":"bytes[]"}],"outputs":[]},
  {"type":"function","name":"setLoginKeys","stateMutability":"nonpayable","inputs":[{"name":"pubKeyHashes","type":"bytes32[]"},{"name":"keyTypes","type":"string[]"},{"name":"kemTypes","type":"string[][]"}],"outputs":[]},
  {"type":"function","name":"removeLoginKeys","stateMutability":"nonpayable","inputs":[{"name":"pubKeyHashes","type":"bytes32[]"}],"outputs":[]},
  {"type":"function","name":"addAuditor","stateMutability":"nonpayable","inputs":[{"name":"auditor","type":"address"}],"outputs":[]},
  {"type":"function","name":"deprecateAuditor","stateMutability":"nonpayable","inputs":[{"name":"auditor","type":"address"},{"name":"reason","type":"string"}],"outputs":[]},
  {"type":"function","name":"setAuditorProfile","stateMutability":"nonpayable","inputs":[{"name":"name","type":"string"},{"name":"description","type":"string"},{"name":"website","type":"string"},{"name":"contact","type":"string"}],"outputs":[]},
  {"type":"function","name":"addAuditReport","stateMutability":"nonpayable","inputs":[{"name":"measurement","type":"bytes32"},{"name":"reportUrl","type":"string"},{"name":"reportHash","type":"bytes32"}],"outputs":[]}
]`

const contractName = "MeasurementRegistry"

const (
	deployDescription = "Deploy the MeasurementRegistry contract: broadcast deploymentData as a " +
		"contract-creation transaction, signed with the deployment wallet. The deploying account " +
		"becomes the contract owner. initialConfigVersion is the configuration version the " +
		"deployment starts from: 0 for a first deployment, or the predecessor contract's current " +
		"configuration version for a successor deployment, so the version sequence continues " +
		"across the migration chain."
	addNodesDescription = "Register the finalized node measurement(s) in the contract's node " +
		"list. Nodes accept RA-TLS connections only from peers whose measurement is in this " +
		"list, and app clients check the node they establish a session with against the same list."
	setConfigDescription = "Write the deployment configuration entries to the contract in one " +
		"call. Once a node has read the contract, these entries override its manifest and " +
		"environment configuration: the chain RPC endpoint and chain id it follows the contract " +
		"on, the node address list, and, when supplied, the TCB policy for collateral " +
		"verification, the NTP server list for the coordinated clock, and the collateral " +
		"endpoint URL."
	setLoginKeysDescription = "Register (or replace) public-key login keys in the contract, one " +
		"record per key, keyed by the SHA-256 hash of the login public key's own bytes: the " +
		"public key itself is never recorded, only its hash. Each record names the key's type " +
		"and lists every session key-negotiation type the key may use, in the TLS parameter " +
		"naming style; a login whose declared negotiation type is outside the recorded list " +
		"is refused. Gateways read these records through the contract and authenticate a " +
		"client presenting the key by verifying its signature on a one-time challenge."
	removeLoginKeysDescription = "Remove the public-key login registrations under the named " +
		"public key hashes. A key whose registration is removed can no longer log in. " +
		"Removing a hash with no registration is a no-op."
)

func parseABI() (abi.ABI, error) {
	return abi.JSON(strings.NewReader(registryABI))
}

// constructorSig renders the constructor's full signature, for
// example "constructor(uint256)".
func constructorSig(parsed abi.ABI) string {
	parts := make([]string, len(parsed.Constructor.Inputs))
	for i, in := range parsed.Constructor.Inputs {
		parts[i] = in.Type.String()
	}
	return "constructor(" + strings.Join(parts, ",") + ")"
}

// deployJSON is the deployment payload document written to
// docker/dist/contract-deploy.json by every build.
type deployJSON struct {
	Contract             string           `json:"contract"`
	Function             string           `json:"function"`
	Description          string           `json:"description"`
	Parameters           deployParameters `json:"parameters"`
	InitialConfigVersion json.RawMessage  `json:"initialConfigVersion"`
	Bytecode             string           `json:"bytecode"`
	DeploymentData       string           `json:"deploymentData"`
}

type deployParameters struct {
	InitialConfigVersion json.RawMessage `json:"initialConfigVersion"`
}

// callJSON is one unsigned setup transaction, annotated with
// what it does and the parameters it carries.
type callJSON struct {
	Label       string      `json:"label"`
	Contract    string      `json:"contract"`
	Function    string      `json:"function"`
	Description string      `json:"description"`
	Parameters  interface{} `json:"parameters"`
	To          string      `json:"to"`
	Value       string      `json:"value"`
	Data        string      `json:"data"`
}

// callsJSON is the setup document written to
// docker/dist/contract-calls.json by a finalize run that was
// given a real contract address.
type callsJSON struct {
	ChainID         json.RawMessage `json:"chainId"`
	Contract        string          `json:"contract"`
	ContractAddress string          `json:"contractAddress"`
	Calls           []callJSON      `json:"calls"`
}

type addNodesParameters struct {
	Measurements []string `json:"measurements"`
}

type configEntryAnnotation struct {
	Key     string `json:"key"`
	KeyHash string `json:"keyHash"`
	Value   string `json:"value"`
}

type setConfigParameters struct {
	Entries []configEntryAnnotation `json:"entries"`
}

// loginKeyInput is one login key of the login-keys --keys
// input: the SHA-256 hash of the login public key's own bytes
// (0x-prefixed hex), the key's type and the session
// key-negotiation types it may use, under their TLS-style
// names.
type loginKeyInput struct {
	PubKeyHash string   `json:"pubKeyHash"`
	KeyType    string   `json:"keyType"`
	KemTypes   []string `json:"kemTypes"`
}

type loginKeyAnnotation struct {
	PubKeyHash string   `json:"pubKeyHash"`
	KeyType    string   `json:"keyType"`
	KemTypes   []string `json:"kemTypes"`
}

type setLoginKeysParameters struct {
	Keys []loginKeyAnnotation `json:"keys"`
}

type removeLoginKeysParameters struct {
	PubKeyHashes []string `json:"pubKeyHashes"`
}

// deploymentPayload builds the deploy document from a compiled
// contract artifact (the Hardhat artifact JSON, which carries
// the deployment bytecode) and the initial configuration version
// the deployment starts from.
func deploymentPayload(artifact []byte, version *big.Int) (*deployJSON, error) {
	var art struct {
		Bytecode string `json:"bytecode"`
	}
	if err := json.Unmarshal(artifact, &art); err != nil {
		return nil, fmt.Errorf("parsing contract artifact: %w", err)
	}
	code := common.FromHex(art.Bytecode)
	if len(code) == 0 {
		return nil, fmt.Errorf("contract artifact carries no bytecode")
	}
	parsed, err := parseABI()
	if err != nil {
		return nil, err
	}
	ctorArgs, err := parsed.Constructor.Inputs.Pack(version)
	if err != nil {
		return nil, fmt.Errorf("encoding constructor argument: %w", err)
	}
	data := append(code, ctorArgs...)
	seed := json.RawMessage(version.String())
	return &deployJSON{
		Contract:             contractName,
		Function:             constructorSig(parsed),
		Description:          deployDescription,
		Parameters:           deployParameters{InitialConfigVersion: seed},
		InitialConfigVersion: seed,
		Bytecode:             "0x" + common.Bytes2Hex(code),
		DeploymentData:       "0x" + common.Bytes2Hex(data),
	}, nil
}

// configEntry is one key/value pair of a setConfig call. The key
// is the keccak256 hash of the entry's dotted name, exactly as
// internal/registry computes the keys it reads.
type configEntry struct {
	name  string
	value []byte
}

// packUint256 ABI-encodes one uint256 value (its 32-byte
// big-endian form), the encoding of the ratls.config.chainId
// entry and of the constructor argument.
func packUint256(v *big.Int) ([]byte, error) {
	uint256, err := abi.NewType("uint256", "", nil)
	if err != nil {
		return nil, err
	}
	return abi.Arguments{{Type: uint256}}.Pack(v)
}

// parseNodeList validates a node list input (the NODES build
// input) and renders it in the canonical shape the contract
// stores: a JSON array of raft address strings, one per node.
// The list carries addresses only: a node's id is generated at
// startup and appears in no configuration. Every entry must
// be a non-empty address, and addresses must be unique.
func parseNodeList(s string) ([]byte, error) {
	var list []string
	if err := json.Unmarshal([]byte(s), &list); err != nil {
		return nil, fmt.Errorf("the node list is not a JSON array of raft address strings: %w", err)
	}
	if len(list) == 0 {
		return nil, fmt.Errorf("the node list is empty; name at least one node")
	}
	seen := map[string]bool{}
	for _, addr := range list {
		if addr == "" {
			return nil, fmt.Errorf("the node list carries an empty entry; every entry is a node's raft address")
		}
		if seen[addr] {
			return nil, fmt.Errorf("node list carries the address %q twice; addresses must be unique", addr)
		}
		seen[addr] = true
	}
	return json.Marshal(list)
}

// issuerCertRecordValue composes the value of the
// ratls.config.oidcIssuerCert entry from the operator's
// inputs: the record's current value as the base (empty
// for the empty set), the pair extracted from a CA-issued
// bundle added or replaced under its certificate's
// fingerprint, and the pairs named by the deletion list
// removed by fingerprint. The entry's value is composed
// whole on every write, as every setConfig value is: a
// deletion lands by writing the set without the pair, and
// deleting a fingerprint the record does not carry is
// refused by name rather than silently standing. Only
// certificate information is ever in the value (see
// registry.ParseOIDCIssuerCert): the bundle itself is
// placed on the nodes, never on the contract.
func issuerCertRecordValue(recordBase, bundlePEM, deleteList string) ([]byte, error) {
	set := make(map[[32]byte]ratls.IssuerCertPair)
	if recordBase != "" {
		parsed, err := registry.ParseOIDCIssuerCert([]byte(recordBase))
		if err != nil {
			return nil, fmt.Errorf("the OIDC issuer certificate record base does not parse: %w", err)
		}
		set = parsed
	}
	for _, name := range strings.Split(deleteList, ",") {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		raw, err := hex.DecodeString(name)
		if err != nil || len(raw) != 32 {
			return nil, fmt.Errorf("the OIDC issuer certificate deletion names %q, which is not a certificate fingerprint (a SHA-256 in hex)", name)
		}
		var fp [32]byte
		copy(fp[:], raw)
		if _, ok := set[fp]; !ok {
			return nil, fmt.Errorf("the OIDC issuer certificate deletion names the fingerprint %s, which the record does not carry", name)
		}
		delete(set, fp)
	}
	if bundlePEM != "" {
		certs, err := ratls.ParseCertificateBundle([]byte(bundlePEM))
		if err != nil {
			return nil, fmt.Errorf("the OIDC issuer certificate bundle does not parse: %w", err)
		}
		pair, err := ratls.IssuerCertInfoFromBundle(certs)
		if err != nil {
			return nil, fmt.Errorf("the OIDC issuer certificate bundle yields no information pair: %w", err)
		}
		set[pair.Cert.Fingerprint] = pair
	}
	value, err := registry.EncodeOIDCIssuerCert(set)
	if err != nil {
		return nil, fmt.Errorf("encode the OIDC issuer certificate record: %w", err)
	}
	return value, nil
}

// setupEntries assembles the configuration entries of the setup
// setConfig call from the finalize inputs, in the order
// contracts/scripts/admin.js writes them: rpc, chainId, nodes,
// tcbPolicy, then ntpServers, collateralUrl, pccsUrl,
// oidcSigningAlg, the OIDC issuer certificate information set
// and the CA bundle pair when supplied. An entry whose input
// is empty or unset is skipped, never written empty.
func setupEntries(rpc string, chainID *big.Int, nodesList, tcbPolicy, ntpServers, collateralURL, pccsURL, oidcSigningAlg, oidcIssuerCert, caBundleURL, caBundleHash string) ([]configEntry, error) {
	var entries []configEntry
	if rpc != "" {
		entries = append(entries, configEntry{"ratls.config.rpc", []byte(rpc)})
	}
	chainIDBytes, err := packUint256(chainID)
	if err != nil {
		return nil, err
	}
	entries = append(entries, configEntry{"ratls.config.chainId", chainIDBytes})
	if nodesList != "" {
		nodes, err := parseNodeList(nodesList)
		if err != nil {
			return nil, err
		}
		entries = append(entries, configEntry{"ratls.config.nodes", nodes})
	}
	if tcbPolicy != "" {
		entries = append(entries, configEntry{"ratls.config.tcbPolicy", []byte(tcbPolicy)})
	}
	if ntpServers != "" {
		var servers []string
		for _, s := range strings.Split(ntpServers, ",") {
			if s = strings.TrimSpace(s); s != "" {
				servers = append(servers, s)
			}
		}
		if len(servers) > 0 {
			list, err := json.Marshal(servers)
			if err != nil {
				return nil, err
			}
			entries = append(entries, configEntry{"ratls.config.ntpServers", list})
		}
	}
	if collateralURL != "" {
		entries = append(entries, configEntry{"ratls.config.collateralUrl", []byte(collateralURL)})
	}
	if pccsURL != "" {
		entries = append(entries, configEntry{"ratls.config.pccsUrl", []byte(pccsURL)})
	}
	// The OIDC signing algorithm entry is optional in exactly
	// the same way: a deployment that leaves it unset runs the
	// node's issuer on the default ecdsa_secp256r1_sha256 (see
	// internal/oidckms). A set value must be one of the
	// TLS-standard names, validated here against the same
	// table the node validates with, so a bad name is refused
	// by this tool rather than by the node's configuration
	// adoption. The node reads the entry only at the issuer
	// key's creation.
	if oidcSigningAlg != "" {
		alg, err := registry.ParseOIDCSigningAlg([]byte(oidcSigningAlg))
		if err != nil {
			return nil, err
		}
		entries = append(entries, configEntry{"ratls.config.oidcSigningAlg", []byte(alg)})
	}
	// The OIDC issuer certificate entry is optional in exactly
	// the same way: it carries the certificate information
	// set for the cluster's signing key — pairs of a
	// CA-issued certificate's information with its root's,
	// keyed by certificate fingerprint — composed by
	// issuerCertRecordValue from the operator's inputs, and
	// while no pair stands in force the nodes' identity
	// certificates are self-signed under that key. The value
	// is validated here against the same parser the node
	// validates with, so a malformed record is refused by
	// this tool rather than by the node's configuration
	// adoption. The certificate body is never in the entry:
	// it is placed on the nodes, not on the contract.
	if oidcIssuerCert != "" {
		if _, err := registry.ParseOIDCIssuerCert([]byte(oidcIssuerCert)); err != nil {
			return nil, err
		}
		entries = append(entries, configEntry{"ratls.config.oidcIssuerCert", []byte(oidcIssuerCert)})
	}
	// The CA bundle entries are a pair: the URL the contract
	// bundle's standalone bytes are fetched from, and the
	// SHA-256 of those bytes. Both or neither: a URL with no
	// hash would make its server a trust root, and the node
	// refuses a state carrying only one of them, so this tool
	// refuses it first, and validates both values against the
	// same parsers the node validates with.
	if (caBundleURL == "") != (caBundleHash == "") {
		return nil, fmt.Errorf("the CA bundle entries are a pair: --ca-bundle-url and --ca-bundle-hash are supplied together or not at all")
	}
	if caBundleURL != "" {
		u, err := registry.ParseCABundleURL([]byte(caBundleURL))
		if err != nil {
			return nil, err
		}
		h, err := registry.ParseCABundleHash([]byte(caBundleHash))
		if err != nil {
			return nil, err
		}
		entries = append(entries,
			configEntry{"ratls.config.caBundleUrl", []byte(u)},
			configEntry{"ratls.config.caBundleHash", []byte(hex.EncodeToString(h[:]))})
	}
	return entries, nil
}

// readableValue renders one configuration entry's encoded value
// for the annotation: the chain id entry as a decimal number,
// every other entry as the text it carries.
func readableValue(e configEntry) string {
	if e.name == "ratls.config.chainId" {
		return new(big.Int).SetBytes(e.value).String()
	}
	return string(e.value)
}

// annotateEntries renders the setConfig annotation from the same
// entries that are encoded into the call.
func annotateEntries(entries []configEntry) setConfigParameters {
	out := setConfigParameters{Entries: make([]configEntryAnnotation, len(entries))}
	for i, e := range entries {
		out.Entries[i] = configEntryAnnotation{
			Key:     e.name,
			KeyHash: "0x" + common.Bytes2Hex(crypto.Keccak256([]byte(e.name))),
			Value:   readableValue(e),
		}
	}
	return out
}

// setupCalls builds the calls document: first the
// addNodeMeasurements call registering the finalized
// measurements, then the single setConfig call carrying every
// configuration entry, the same two calls in the same order as
// the setup action of contracts/scripts/admin.js.
func setupCalls(contract common.Address, chainID *big.Int, measurements [][32]byte, entries []configEntry) (*callsJSON, error) {
	if len(measurements) == 0 {
		return nil, fmt.Errorf("no measurements to register")
	}
	parsed, err := parseABI()
	if err != nil {
		return nil, err
	}
	addData, err := parsed.Pack("addNodeMeasurements", measurements)
	if err != nil {
		return nil, fmt.Errorf("encoding addNodeMeasurements: %w", err)
	}
	keys := make([][32]byte, len(entries))
	values := make([][]byte, len(entries))
	for i, e := range entries {
		keys[i] = crypto.Keccak256Hash([]byte(e.name))
		values[i] = e.value
	}
	setData, err := parsed.Pack("setConfig", keys, values)
	if err != nil {
		return nil, fmt.Errorf("encoding setConfig: %w", err)
	}
	ms := make([]string, len(measurements))
	for i, m := range measurements {
		ms[i] = "0x" + common.Bytes2Hex(m[:])
	}
	to := contract.Hex()
	return &callsJSON{
		ChainID:         json.RawMessage(chainID.String()),
		Contract:        contractName,
		ContractAddress: to,
		Calls: []callJSON{
			{
				Label:       "addNodeMeasurements",
				Contract:    contractName,
				Function:    parsed.Methods["addNodeMeasurements"].Sig,
				Description: addNodesDescription,
				Parameters:  addNodesParameters{Measurements: ms},
				To:          to,
				Value:       "0",
				Data:        "0x" + common.Bytes2Hex(addData),
			},
			{
				Label:       "setConfig",
				Contract:    contractName,
				Function:    parsed.Methods["setConfig"].Sig,
				Description: setConfigDescription,
				Parameters:  annotateEntries(entries),
				To:          to,
				Value:       "0",
				Data:        "0x" + common.Bytes2Hex(setData),
			},
		},
	}, nil
}

// readMeasurements loads a measurements.json document (a JSON
// object mapping names to 0x-prefixed measurements, as written
// by docker/measure.py) and returns the measurements in name
// order.
func readMeasurements(path string) ([][32]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc map[string]string
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}
	names := make([]string, 0, len(doc))
	for name := range doc {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([][32]byte, 0, len(names))
	for _, name := range names {
		m := common.FromHex(doc[name])
		if len(m) != 32 {
			return nil, fmt.Errorf("measurement %q in %s is %d bytes, want 32", name, path, len(m))
		}
		var fixed [32]byte
		copy(fixed[:], m)
		out = append(out, fixed)
	}
	return out, nil
}

func parseDecimal(s, what string) (*big.Int, error) {
	v, ok := new(big.Int).SetString(s, 10)
	if !ok {
		return nil, fmt.Errorf("%s %q is not a decimal integer", what, s)
	}
	return v, nil
}

func runDeploy(args []string) error {
	fs := flag.NewFlagSet("deploy", flag.ContinueOnError)
	artifact := fs.String("artifact", "", "path to the compiled MeasurementRegistry artifact JSON")
	version := fs.String("initial-config-version", "0", "initial configuration version the deployment starts from (decimal)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *artifact == "" {
		return fmt.Errorf("--artifact is required")
	}
	seed, err := parseDecimal(*version, "initial configuration version")
	if err != nil {
		return err
	}
	b, err := os.ReadFile(*artifact)
	if err != nil {
		return err
	}
	doc, err := deploymentPayload(b, seed)
	if err != nil {
		return err
	}
	return printJSON(doc)
}

func runCalls(args []string) error {
	fs := flag.NewFlagSet("calls", flag.ContinueOnError)
	addr := fs.String("contract-addr", "", "deployed registry contract address")
	chainID := fs.String("chain-id", "", "chain id of the deployment (decimal)")
	measurementsPath := fs.String("measurements", "", "path to measurements.json from the finalize run")
	rpc := fs.String("rpc", "", "chain RPC endpoint (ratls.config.rpc)")
	nodes := fs.String("nodes", "", "node list, a JSON array of raft address strings (the ratls.config.nodes entry; the NODES build input)")
	tcbPolicy := fs.String("tcb-policy", "", "TCB policy JSON (ratls.config.tcbPolicy); skipped when empty")
	ntpServers := fs.String("ntp-servers", "", "comma-separated NTP servers (ratls.config.ntpServers); skipped when empty")
	collateralURL := fs.String("collateral-url", "", "PCS base URL (ratls.config.collateralUrl); skipped when empty")
	pccsURL := fs.String("pccs-url", "", "PCCS URL for quote generation (ratls.config.pccsUrl); skipped when empty")
	oidcSigningAlg := fs.String("oidc-signing-alg", "", "OIDC issuer signing algorithm, a TLS-standard name (ratls.config.oidcSigningAlg); skipped when empty, and the issuer then creates its key under the default ecdsa_secp256r1_sha256")
	oidcIssuerCert := fs.String("oidc-issuer-cert", "", "path to the PEM bundle a CA issued for the cluster's signing key: the pair extracted from it (the issued certificate's information with its root's, keyed by the certificate's fingerprint) is added to the ratls.config.oidcIssuerCert record set; only the information is recorded, never the bundle, whose place is on the nodes; composes over --oidc-issuer-certs-record with --oidc-issuer-cert-delete, and when none of the three is given no entry is written and the nodes' identity certificates stay self-signed under the key")
	oidcIssuerCertsRecord := fs.String("oidc-issuer-certs-record", "", "path to a file carrying the current ratls.config.oidcIssuerCert record value, the base the --oidc-issuer-cert addition and the --oidc-issuer-cert-delete removals compose over; without it the composition starts from the empty set")
	oidcIssuerCertDelete := fs.String("oidc-issuer-cert-delete", "", "comma-separated certificate fingerprints (the SHA-256 of a certificate's DER, in hex) whose pairs are removed from the ratls.config.oidcIssuerCert record set; a fingerprint the record does not carry is refused")
	caBundleURL := fs.String("ca-bundle-url", "", "URL the contract CA bundle's standalone bytes are fetched from (ratls.config.caBundleUrl); a pair with --ca-bundle-hash, both or neither")
	caBundleHash := fs.String("ca-bundle-hash", "", "SHA-256 of the contract CA bundle's bytes, in hex (ratls.config.caBundleHash); a pair with --ca-bundle-url, both or neither")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !common.IsHexAddress(*addr) {
		return fmt.Errorf("--contract-addr %q is not an address", *addr)
	}
	chain, err := parseDecimal(*chainID, "chain id")
	if err != nil {
		return err
	}
	measurements, err := readMeasurements(*measurementsPath)
	if err != nil {
		return err
	}
	var issuerCertRecord string
	if *oidcIssuerCert != "" || *oidcIssuerCertsRecord != "" || *oidcIssuerCertDelete != "" {
		var recordBase, bundlePEM string
		if *oidcIssuerCertsRecord != "" {
			raw, err := os.ReadFile(*oidcIssuerCertsRecord)
			if err != nil {
				return fmt.Errorf("read the OIDC issuer certificate record: %w", err)
			}
			recordBase = string(raw)
		}
		if *oidcIssuerCert != "" {
			raw, err := os.ReadFile(*oidcIssuerCert)
			if err != nil {
				return fmt.Errorf("read the OIDC issuer certificate bundle: %w", err)
			}
			bundlePEM = string(raw)
		}
		value, err := issuerCertRecordValue(recordBase, bundlePEM, *oidcIssuerCertDelete)
		if err != nil {
			return err
		}
		issuerCertRecord = string(value)
	}
	entries, err := setupEntries(*rpc, chain, *nodes, *tcbPolicy, *ntpServers, *collateralURL, *pccsURL, *oidcSigningAlg, issuerCertRecord, *caBundleURL, *caBundleHash)
	if err != nil {
		return err
	}
	doc, err := setupCalls(common.HexToAddress(*addr), chain, measurements, entries)
	if err != nil {
		return err
	}
	return printJSON(doc)
}

// parsePubKeyHash validates one 0x-prefixed public key hash
// input: exactly 32 bytes and never the zero hash, which the
// contract itself refuses — the operator hears it here, in
// words, instead of from a reverted transaction.
func parsePubKeyHash(s string) ([32]byte, error) {
	var out [32]byte
	b := common.FromHex(s)
	if len(b) != 32 {
		return out, fmt.Errorf("public key hash %q is %d bytes, want 32 (a 0x-prefixed SHA-256 hash)", s, len(b))
	}
	copy(out[:], b)
	if out == [32]byte{} {
		return out, fmt.Errorf("public key hash %q is the zero hash; a registration needs the SHA-256 hash of a real public key", s)
	}
	return out, nil
}

// loginKeyCalls builds the login-keys document: the setLoginKeys
// call registering the given keys, then the removeLoginKeys call
// removing the given hashes, each only when its input is
// non-empty. The inputs are validated against the contract's own
// requirements (non-empty key type, at least one negotiation
// type, no empty type name) so a malformed registration is
// reported here rather than reverting on chain.
func loginKeyCalls(contract common.Address, chainID *big.Int, keys []loginKeyInput, remove []string) (*callsJSON, error) {
	if len(keys) == 0 && len(remove) == 0 {
		return nil, fmt.Errorf("nothing to do: give --keys, --remove, or both")
	}
	parsed, err := parseABI()
	if err != nil {
		return nil, err
	}
	to := contract.Hex()
	doc := &callsJSON{
		ChainID:         json.RawMessage(chainID.String()),
		Contract:        contractName,
		ContractAddress: to,
	}
	if len(keys) > 0 {
		hashes := make([][32]byte, len(keys))
		keyTypes := make([]string, len(keys))
		kemTypes := make([][]string, len(keys))
		annotations := make([]loginKeyAnnotation, len(keys))
		for i, k := range keys {
			h, err := parsePubKeyHash(k.PubKeyHash)
			if err != nil {
				return nil, err
			}
			if k.KeyType == "" {
				return nil, fmt.Errorf("login key %s carries no key type; name the key's type (for example \"ed25519\")", k.PubKeyHash)
			}
			if len(k.KemTypes) == 0 {
				return nil, fmt.Errorf("login key %s lists no session key-negotiation types; record every type the key may use (for example \"X25519MLKEM768\")", k.PubKeyHash)
			}
			for _, kt := range k.KemTypes {
				if kt == "" {
					return nil, fmt.Errorf("login key %s lists an empty session key-negotiation type", k.PubKeyHash)
				}
			}
			hashes[i] = h
			keyTypes[i] = k.KeyType
			kemTypes[i] = k.KemTypes
			annotations[i] = loginKeyAnnotation{
				PubKeyHash: "0x" + common.Bytes2Hex(h[:]),
				KeyType:    k.KeyType,
				KemTypes:   k.KemTypes,
			}
		}
		data, err := parsed.Pack("setLoginKeys", hashes, keyTypes, kemTypes)
		if err != nil {
			return nil, fmt.Errorf("encoding setLoginKeys: %w", err)
		}
		doc.Calls = append(doc.Calls, callJSON{
			Label:       "setLoginKeys",
			Contract:    contractName,
			Function:    parsed.Methods["setLoginKeys"].Sig,
			Description: setLoginKeysDescription,
			Parameters:  setLoginKeysParameters{Keys: annotations},
			To:          to,
			Value:       "0",
			Data:        "0x" + common.Bytes2Hex(data),
		})
	}
	if len(remove) > 0 {
		hashes := make([][32]byte, len(remove))
		shown := make([]string, len(remove))
		for i, s := range remove {
			h, err := parsePubKeyHash(s)
			if err != nil {
				return nil, err
			}
			hashes[i] = h
			shown[i] = "0x" + common.Bytes2Hex(h[:])
		}
		data, err := parsed.Pack("removeLoginKeys", hashes)
		if err != nil {
			return nil, fmt.Errorf("encoding removeLoginKeys: %w", err)
		}
		doc.Calls = append(doc.Calls, callJSON{
			Label:       "removeLoginKeys",
			Contract:    contractName,
			Function:    parsed.Methods["removeLoginKeys"].Sig,
			Description: removeLoginKeysDescription,
			Parameters:  removeLoginKeysParameters{PubKeyHashes: shown},
			To:          to,
			Value:       "0",
			Data:        "0x" + common.Bytes2Hex(data),
		})
	}
	return doc, nil
}

func printJSON(doc interface{}) error {
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(b))
	return nil
}

func runLoginKeys(args []string) error {
	fs := flag.NewFlagSet("login-keys", flag.ContinueOnError)
	addr := fs.String("contract-addr", "", "deployed registry contract address")
	chainID := fs.String("chain-id", "", "chain id of the deployment (decimal)")
	keysJSON := fs.String("keys", "", `login keys to register, a JSON array of {"pubKeyHash","keyType","kemTypes"} objects`)
	removeJSON := fs.String("remove", "", "public key hashes to remove, a JSON array of 0x-prefixed hashes")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !common.IsHexAddress(*addr) {
		return fmt.Errorf("--contract-addr %q is not an address", *addr)
	}
	chain, err := parseDecimal(*chainID, "chain id")
	if err != nil {
		return err
	}
	var keys []loginKeyInput
	if *keysJSON != "" {
		if err := json.Unmarshal([]byte(*keysJSON), &keys); err != nil {
			return fmt.Errorf("--keys is not a JSON array of {\"pubKeyHash\",\"keyType\",\"kemTypes\"} objects: %w", err)
		}
	}
	var remove []string
	if *removeJSON != "" {
		if err := json.Unmarshal([]byte(*removeJSON), &remove); err != nil {
			return fmt.Errorf("--remove is not a JSON array of 0x-prefixed public key hashes: %w", err)
		}
	}
	doc, err := loginKeyCalls(common.HexToAddress(*addr), chain, keys, remove)
	if err != nil {
		return err
	}
	return printJSON(doc)
}

const (
	addAuditorDescription = "Place the address on the contract's active auditor list. The " +
		"contract records the join itself: the joined block and its time are the block this " +
		"call lands in, never parameters of the call, and the join is appended to the join " +
		"history. Only an active auditor can write its profile and file audit reports. " +
		"Broadcast with the contract owner's key (or, once set, through the passkey), like " +
		"every management call."
	deprecateAuditorDescription = "Remove the auditor from the active list and append the " +
		"deprecation to the deprecation history, with the block it happens in, its time (both " +
		"recorded by the contract itself) and the reason given here. The history is never " +
		"rewritten, and the auditor's profile and filed reports stay readable. Broadcast " +
		"with the contract owner's key (or, once set, through the passkey)."
	setAuditorProfileDescription = "Write the calling auditor's own public profile: its " +
		"name, description, website and contact (one free-text field, one contact or " +
		"several). The profile written is always the caller's own. Broadcast from the " +
		"auditor's own wallet; the call succeeds only while that wallet is an active auditor."
	addAuditReportDescription = "File an audit report against a measurement: the report's " +
		"URL and the report file's hash, recorded under the filing auditor's own address " +
		"with the block and time the contract itself records. A measurement carries many " +
		"reports and reports are never deleted. Broadcast from the auditor's own wallet; " +
		"the call succeeds only while that wallet is an active auditor."
)

// auditorDeprecationInput is one deprecation of the auditors
// --deprecate input: the auditor's address and the reason
// recorded with the deprecation.
type auditorDeprecationInput struct {
	Auditor string `json:"auditor"`
	Reason  string `json:"reason"`
}

// auditorProfileInput is the auditors --profile input: the
// caller's own auditor profile.
type auditorProfileInput struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Website     string `json:"website"`
	Contact     string `json:"contact"`
}

// auditReportInput is one report of the auditors --reports
// input: the measurement it covers (0x-prefixed hex), the
// report's URL and the report file's hash (0x-prefixed hex).
type auditReportInput struct {
	Measurement string `json:"measurement"`
	ReportURL   string `json:"reportUrl"`
	ReportHash  string `json:"reportHash"`
}

type addAuditorParameters struct {
	Auditor string `json:"auditor"`
}

type deprecateAuditorParameters struct {
	Auditor string `json:"auditor"`
	Reason  string `json:"reason"`
}

type auditReportAnnotation struct {
	Measurement string `json:"measurement"`
	ReportURL   string `json:"reportUrl"`
	ReportHash  string `json:"reportHash"`
}

type addAuditReportParameters struct {
	Report auditReportAnnotation `json:"report"`
}

// parseAddressArg validates one address input.
func parseAddressArg(s, what string) (common.Address, error) {
	if !common.IsHexAddress(s) {
		return common.Address{}, fmt.Errorf("%s %q is not an address", what, s)
	}
	return common.HexToAddress(s), nil
}

// parseBytes32Arg validates one 0x-prefixed 32-byte input.
func parseBytes32Arg(s, what string) ([32]byte, error) {
	var out [32]byte
	b := common.FromHex(s)
	if len(b) != 32 {
		return out, fmt.Errorf("%s %q is %d bytes, want 32 (0x-prefixed hex)", what, s, len(b))
	}
	copy(out[:], b)
	return out, nil
}

// auditorCalls builds the auditors document: one addAuditor
// call per added address, one deprecateAuditor call per
// deprecation, the setAuditorProfile call for the caller's own
// profile when given, and one addAuditReport call per report,
// each only when its input is non-empty.
func auditorCalls(contract common.Address, chainID *big.Int, add []string, deprecate []auditorDeprecationInput, profile *auditorProfileInput, reports []auditReportInput) (*callsJSON, error) {
	if len(add) == 0 && len(deprecate) == 0 && profile == nil && len(reports) == 0 {
		return nil, fmt.Errorf("nothing to do: give --add, --deprecate, --profile, --reports, or several")
	}
	parsed, err := parseABI()
	if err != nil {
		return nil, err
	}
	to := contract.Hex()
	doc := &callsJSON{
		ChainID:         json.RawMessage(chainID.String()),
		Contract:        contractName,
		ContractAddress: to,
	}
	appendCall := func(label, description string, params interface{}, data []byte) {
		doc.Calls = append(doc.Calls, callJSON{
			Label:       label,
			Contract:    contractName,
			Function:    parsed.Methods[label].Sig,
			Description: description,
			Parameters:  params,
			To:          to,
			Value:       "0",
			Data:        "0x" + common.Bytes2Hex(data),
		})
	}
	for _, s := range add {
		addr, err := parseAddressArg(s, "auditor address")
		if err != nil {
			return nil, err
		}
		data, err := parsed.Pack("addAuditor", addr)
		if err != nil {
			return nil, fmt.Errorf("encoding addAuditor: %w", err)
		}
		appendCall("addAuditor", addAuditorDescription, addAuditorParameters{Auditor: addr.Hex()}, data)
	}
	for _, d := range deprecate {
		addr, err := parseAddressArg(d.Auditor, "auditor address")
		if err != nil {
			return nil, err
		}
		data, err := parsed.Pack("deprecateAuditor", addr, d.Reason)
		if err != nil {
			return nil, fmt.Errorf("encoding deprecateAuditor: %w", err)
		}
		appendCall("deprecateAuditor", deprecateAuditorDescription,
			deprecateAuditorParameters{Auditor: addr.Hex(), Reason: d.Reason}, data)
	}
	if profile != nil {
		data, err := parsed.Pack("setAuditorProfile", profile.Name, profile.Description, profile.Website, profile.Contact)
		if err != nil {
			return nil, fmt.Errorf("encoding setAuditorProfile: %w", err)
		}
		appendCall("setAuditorProfile", setAuditorProfileDescription, *profile, data)
	}
	for _, rep := range reports {
		m, err := parseBytes32Arg(rep.Measurement, "measurement")
		if err != nil {
			return nil, err
		}
		if m == [32]byte{} {
			return nil, fmt.Errorf("measurement %q is zero; a report covers a real measurement", rep.Measurement)
		}
		h, err := parseBytes32Arg(rep.ReportHash, "report hash")
		if err != nil {
			return nil, err
		}
		data, err := parsed.Pack("addAuditReport", m, rep.ReportURL, h)
		if err != nil {
			return nil, fmt.Errorf("encoding addAuditReport: %w", err)
		}
		appendCall("addAuditReport", addAuditReportDescription, addAuditReportParameters{Report: auditReportAnnotation{
			Measurement: "0x" + common.Bytes2Hex(m[:]),
			ReportURL:   rep.ReportURL,
			ReportHash:  "0x" + common.Bytes2Hex(h[:]),
		}}, data)
	}
	return doc, nil
}

func runAuditors(args []string) error {
	fs := flag.NewFlagSet("auditors", flag.ContinueOnError)
	addr := fs.String("contract-addr", "", "deployed registry contract address")
	chainID := fs.String("chain-id", "", "chain id of the deployment (decimal)")
	addJSON := fs.String("add", "", "auditor addresses to place on the active list, a JSON array of addresses")
	deprecateJSON := fs.String("deprecate", "", `auditors to deprecate, a JSON array of {"auditor","reason"} objects`)
	profileJSON := fs.String("profile", "", `the caller's own auditor profile, a JSON {"name","description","website","contact"} object`)
	reportsJSON := fs.String("reports", "", `audit reports to file, a JSON array of {"measurement","reportUrl","reportHash"} objects`)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !common.IsHexAddress(*addr) {
		return fmt.Errorf("--contract-addr %q is not an address", *addr)
	}
	chain, err := parseDecimal(*chainID, "chain id")
	if err != nil {
		return err
	}
	var add []string
	if *addJSON != "" {
		if err := json.Unmarshal([]byte(*addJSON), &add); err != nil {
			return fmt.Errorf("--add is not a JSON array of addresses: %w", err)
		}
	}
	var deprecate []auditorDeprecationInput
	if *deprecateJSON != "" {
		if err := json.Unmarshal([]byte(*deprecateJSON), &deprecate); err != nil {
			return fmt.Errorf("--deprecate is not a JSON array of {\"auditor\",\"reason\"} objects: %w", err)
		}
	}
	var profile *auditorProfileInput
	if *profileJSON != "" {
		profile = &auditorProfileInput{}
		if err := json.Unmarshal([]byte(*profileJSON), profile); err != nil {
			return fmt.Errorf("--profile is not a JSON {\"name\",\"description\",\"website\",\"contact\"} object: %w", err)
		}
	}
	var reports []auditReportInput
	if *reportsJSON != "" {
		if err := json.Unmarshal([]byte(*reportsJSON), &reports); err != nil {
			return fmt.Errorf("--reports is not a JSON array of {\"measurement\",\"reportUrl\",\"reportHash\"} objects: %w", err)
		}
	}
	doc, err := auditorCalls(common.HexToAddress(*addr), chain, add, deprecate, profile, reports)
	if err != nil {
		return err
	}
	return printJSON(doc)
}

// auditorInfoJSON is one auditor record as audit-read prints
// it.
type auditorInfoJSON struct {
	Address     string `json:"address"`
	Registered  bool   `json:"registered"`
	Active      bool   `json:"active"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Website     string `json:"website"`
	Contact     string `json:"contact"`
	JoinedBlock uint64 `json:"joinedBlock"`
	JoinedAt    uint64 `json:"joinedAt"`
}

// deprecationJSON is one deprecation history entry as
// audit-read prints it.
type deprecationJSON struct {
	Auditor     string `json:"auditor"`
	BlockNumber uint64 `json:"blockNumber"`
	BlockTime   uint64 `json:"blockTime"`
	Reason      string `json:"reason"`
}

// joinJSON is one join history entry as audit-read prints it.
type joinJSON struct {
	Auditor     string `json:"auditor"`
	BlockNumber uint64 `json:"blockNumber"`
	BlockTime   uint64 `json:"blockTime"`
}

// auditReportJSON is one audit report as audit-read prints it.
type auditReportJSON struct {
	Auditor     string `json:"auditor"`
	Measurement string `json:"measurement"`
	ReportURL   string `json:"reportUrl"`
	ReportHash  string `json:"reportHash"`
	BlockNumber uint64 `json:"blockNumber"`
	BlockTime   uint64 `json:"blockTime"`
}

// auditReadJSON is the audit-read result document: the query
// that was run and exactly the entries it returned, with the
// list's total count for the paginated queries.
type auditReadJSON struct {
	Contract        string            `json:"contract"`
	ContractAddress string            `json:"contractAddress"`
	Query           string            `json:"query"`
	Offset          uint64            `json:"offset,omitempty"`
	Limit           uint64            `json:"limit,omitempty"`
	Total           *uint64           `json:"total,omitempty"`
	Auditors        []string          `json:"auditors,omitempty"`
	Auditor         *auditorInfoJSON  `json:"auditor,omitempty"`
	Deprecations    []deprecationJSON `json:"deprecations,omitempty"`
	Joins           []joinJSON        `json:"joins,omitempty"`
	Reports         []auditReportJSON `json:"reports,omitempty"`
}

func renderAuditorInfo(addr common.Address, info registry.AuditorInfo) auditorInfoJSON {
	return auditorInfoJSON{
		Address:     addr.Hex(),
		Registered:  info.Registered,
		Active:      info.Active,
		Name:        info.Name,
		Description: info.Description,
		Website:     info.Website,
		Contact:     info.Contact,
		JoinedBlock: info.JoinedBlock,
		JoinedAt:    info.JoinedAt,
	}
}

func renderDeprecations(in []registry.Deprecation) []deprecationJSON {
	out := make([]deprecationJSON, len(in))
	for i, d := range in {
		out[i] = deprecationJSON{
			Auditor:     d.Auditor.Hex(),
			BlockNumber: d.BlockNumber,
			BlockTime:   d.BlockTime,
			Reason:      d.Reason,
		}
	}
	return out
}

func renderJoins(in []registry.JoinRecord) []joinJSON {
	out := make([]joinJSON, len(in))
	for i, j := range in {
		out[i] = joinJSON{
			Auditor:     j.Auditor.Hex(),
			BlockNumber: j.BlockNumber,
			BlockTime:   j.BlockTime,
		}
	}
	return out
}

func renderReports(in []registry.AuditReport) []auditReportJSON {
	out := make([]auditReportJSON, len(in))
	for i, rep := range in {
		out[i] = auditReportJSON{
			Auditor:     rep.Auditor.Hex(),
			Measurement: "0x" + common.Bytes2Hex(rep.Measurement[:]),
			ReportURL:   rep.ReportURL,
			ReportHash:  "0x" + common.Bytes2Hex(rep.ReportHash[:]),
			BlockNumber: rep.BlockNumber,
			BlockTime:   rep.BlockTime,
		}
	}
	return out
}

func runAuditRead(args []string) error {
	fs := flag.NewFlagSet("audit-read", flag.ContinueOnError)
	rpc := fs.String("rpc", "", "chain RPC endpoint")
	addr := fs.String("contract-addr", "", "deployed registry contract address")
	offset := fs.Uint64("offset", 0, "page offset for the list queries")
	limit := fs.Uint64("limit", 100, "page size for the list queries")
	listAuditors := fs.Bool("auditors", false, "read one page of the active auditor list")
	auditorInfo := fs.String("auditor", "", "read this auditor address's record")
	listDeprecations := fs.Bool("deprecations", false, "read one page of the deprecation history")
	listJoins := fs.Bool("joins", false, "read one page of the join history")
	measurement := fs.String("measurement", "", "read one page of the reports on this measurement (0x-prefixed hex)")
	reportsBy := fs.String("reports-by", "", "read one page of the reports this auditor address has filed")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *rpc == "" {
		return fmt.Errorf("--rpc is required")
	}
	if !common.IsHexAddress(*addr) {
		return fmt.Errorf("--contract-addr %q is not an address", *addr)
	}
	queries := 0
	for _, chosen := range []bool{*listAuditors, *auditorInfo != "", *listDeprecations, *listJoins, *measurement != "", *reportsBy != ""} {
		if chosen {
			queries++
		}
	}
	if queries != 1 {
		return fmt.Errorf("choose exactly one query: --auditors, --auditor, --deprecations, --joins, --measurement or --reports-by")
	}
	reg, err := registry.NewEthRegistry(*rpc, common.HexToAddress(*addr))
	if err != nil {
		return err
	}
	ctx := context.Background()
	doc := &auditReadJSON{
		Contract:        contractName,
		ContractAddress: common.HexToAddress(*addr).Hex(),
	}
	paged := func() { doc.Offset, doc.Limit = *offset, *limit }
	switch {
	case *listAuditors:
		doc.Query = "auditors"
		paged()
		page, total, err := reg.Auditors(ctx, *offset, *limit)
		if err != nil {
			return err
		}
		doc.Total = &total
		doc.Auditors = make([]string, len(page))
		for i, a := range page {
			doc.Auditors[i] = a.Hex()
		}
	case *auditorInfo != "":
		doc.Query = "auditorInfo"
		target, err := parseAddressArg(*auditorInfo, "auditor address")
		if err != nil {
			return err
		}
		info, err := reg.AuditorInfo(ctx, target)
		if err != nil {
			return err
		}
		rendered := renderAuditorInfo(target, info)
		doc.Auditor = &rendered
	case *listDeprecations:
		doc.Query = "deprecations"
		paged()
		page, total, err := reg.Deprecations(ctx, *offset, *limit)
		if err != nil {
			return err
		}
		doc.Total = &total
		doc.Deprecations = renderDeprecations(page)
	case *listJoins:
		doc.Query = "joinHistory"
		paged()
		page, total, err := reg.JoinHistory(ctx, *offset, *limit)
		if err != nil {
			return err
		}
		doc.Total = &total
		doc.Joins = renderJoins(page)
	case *measurement != "":
		doc.Query = "auditReports"
		paged()
		m, err := parseBytes32Arg(*measurement, "measurement")
		if err != nil {
			return err
		}
		page, total, err := reg.AuditReports(ctx, m, *offset, *limit)
		if err != nil {
			return err
		}
		doc.Total = &total
		doc.Reports = renderReports(page)
	case *reportsBy != "":
		doc.Query = "auditReportsByAuditor"
		paged()
		target, err := parseAddressArg(*reportsBy, "auditor address")
		if err != nil {
			return err
		}
		page, total, err := reg.AuditReportsByAuditor(ctx, target, *offset, *limit)
		if err != nil {
			return err
		}
		doc.Total = &total
		doc.Reports = renderReports(page)
	}
	return printJSON(doc)
}

func main() {
	var err error
	switch {
	case len(os.Args) >= 2 && os.Args[1] == "deploy":
		err = runDeploy(os.Args[2:])
	case len(os.Args) >= 2 && os.Args[1] == "calls":
		err = runCalls(os.Args[2:])
	case len(os.Args) >= 2 && os.Args[1] == "login-keys":
		err = runLoginKeys(os.Args[2:])
	case len(os.Args) >= 2 && os.Args[1] == "auditors":
		err = runAuditors(os.Args[2:])
	case len(os.Args) >= 2 && os.Args[1] == "audit-read":
		err = runAuditRead(os.Args[2:])
	default:
		err = fmt.Errorf("usage: contract-calls deploy|calls|login-keys|auditors|audit-read [flags]")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "contract-calls:", err)
		os.Exit(1)
	}
}
