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
// The build runs this tool inside the image build (see
// docker/Dockerfile): deploy on every build, calls during
// finalize, and only when finalize was given a real contract
// address.
package main

import (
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
)

// registryABI is the deployment and setup surface of
// MeasurementRegistry used by this tool. It must match
// contracts/contracts/MeasurementRegistry.sol.
const registryABI = `[
  {"type":"constructor","stateMutability":"nonpayable","inputs":[{"name":"initialConfigVersion","type":"uint256"}]},
  {"type":"function","name":"addNodeMeasurements","stateMutability":"nonpayable","inputs":[{"name":"ms","type":"bytes32[]"}],"outputs":[]},
  {"type":"function","name":"setConfig","stateMutability":"nonpayable","inputs":[{"name":"keys","type":"bytes32[]"},{"name":"values","type":"bytes[]"}],"outputs":[]}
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

// nodeListEntry is one entry of the ratls.config.nodes list:
// the node's unique id and its advertised raft address. A node
// recognises itself in the list by its id alone, never by its
// address.
type nodeListEntry struct {
	ID   string `json:"id"`
	Raft string `json:"raft"`
}

// parseNodeList validates a node list input (the NODES build
// input) and renders it in the canonical shape the contract
// stores: a JSON array of {"id", "raft"} entries. Every entry
// must carry both fields, and ids must be unique.
func parseNodeList(s string) ([]byte, error) {
	var list []nodeListEntry
	if err := json.Unmarshal([]byte(s), &list); err != nil {
		return nil, fmt.Errorf("the node list is not a JSON array of {\"id\", \"raft\"} entries: %w", err)
	}
	if len(list) == 0 {
		return nil, fmt.Errorf("the node list is empty; name at least one node")
	}
	seen := map[string]bool{}
	for _, e := range list {
		if e.ID == "" {
			return nil, fmt.Errorf("node list entry with raft address %q carries no id; every entry needs a unique id and a raft address", e.Raft)
		}
		if e.Raft == "" {
			return nil, fmt.Errorf("node list entry %q carries no raft address; every entry needs a unique id and a raft address", e.ID)
		}
		if seen[e.ID] {
			return nil, fmt.Errorf("node list carries the id %q twice; ids must be unique", e.ID)
		}
		seen[e.ID] = true
	}
	return json.Marshal(list)
}

// setupEntries assembles the configuration entries of the setup
// setConfig call from the finalize inputs, in the order
// contracts/scripts/admin.js writes them: rpc, chainId, nodes,
// tcbPolicy, then ntpServers and collateralUrl when supplied.
// An entry whose input is empty or unset is skipped, never
// written empty.
func setupEntries(rpc string, chainID *big.Int, nodesList, tcbPolicy, ntpServers, collateralURL string) ([]configEntry, error) {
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
	nodes := fs.String("nodes", "", "node list, a JSON array of {\"id\",\"raft\"} entries (the ratls.config.nodes entry; the NODES build input)")
	tcbPolicy := fs.String("tcb-policy", "", "TCB policy JSON (ratls.config.tcbPolicy); skipped when empty")
	ntpServers := fs.String("ntp-servers", "", "comma-separated NTP servers (ratls.config.ntpServers); skipped when empty")
	collateralURL := fs.String("collateral-url", "", "PCS base URL (ratls.config.collateralUrl); skipped when empty")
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
	entries, err := setupEntries(*rpc, chain, *nodes, *tcbPolicy, *ntpServers, *collateralURL)
	if err != nil {
		return err
	}
	doc, err := setupCalls(common.HexToAddress(*addr), chain, measurements, entries)
	if err != nil {
		return err
	}
	return printJSON(doc)
}

func printJSON(doc interface{}) error {
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(b))
	return nil
}

func main() {
	var err error
	switch {
	case len(os.Args) >= 2 && os.Args[1] == "deploy":
		err = runDeploy(os.Args[2:])
	case len(os.Args) >= 2 && os.Args[1] == "calls":
		err = runCalls(os.Args[2:])
	default:
		err = fmt.Errorf("usage: contract-calls deploy|calls [flags]")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "contract-calls:", err)
		os.Exit(1)
	}
}
