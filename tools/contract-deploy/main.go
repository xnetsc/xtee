// Command contract-deploy carries out the on-chain half of a
// deployment, on the operator's machine, with the operator's own
// key: it deploys the MeasurementRegistry contract from the
// unsigned deployment payload the build produced, and, after the
// finalize run, broadcasts the ordered setup calls the finalize
// run produced, verifying every receipt.
//
// Three subcommands, matching the moments a key is needed:
//
//	contract-deploy deploy --rpc URL --chain-id N \
//	    --payload docker/dist/contract-deploy.json \
//	    (--key-file PATH | --key-env VAR) [--env-file .env]
//	contract-deploy apply --rpc URL --chain-id N \
//	    --calls docker/dist/contract-calls.json \
//	    (--key-file PATH | --key-env VAR)
//	contract-deploy update-nodes \
//	    (--key-file PATH | --key-env VAR) [--env-file .env]
//
// The key is accepted only as the path of a file holding it or
// as the name of an environment variable holding it. It is never
// printed, never written anywhere, and no build step ever sees
// it: the build artifacts stay unsigned payloads, and signing
// happens here, at deployment time, on the operator's machine.
//
// deploy verifies that the RPC endpoint's actual chain id equals
// --chain-id before sending anything, deploys the contract,
// confirms the deployment receipt and the code at the resulting
// address, then writes the chain configuration start
// (CONTRACT_ADDR, REGISTRY_RPC, CHAIN_ID) into the env file the
// finalize step and the manifest rendering read (the repository
// root .env by default), so the operator runs finalize next
// without editing anything. The write-back replaces existing
// lines and appends missing ones, so rerunning it is idempotent.
//
// apply verifies the chain id the same way, checks that the
// calls document names the same chain and that every call targets
// the document's contract, then broadcasts the calls in order,
// verifying each receipt before sending the next.
//
// update-nodes is the standing node-list operation. The operator
// edits the NODES entry of the env file (the operator-side home
// of the list) and runs the tool once: it reads the chain
// configuration start (REGISTRY_RPC, CHAIN_ID, CONTRACT_ADDR) and
// the NODES list from that file, compares the list with the one
// the contract currently holds, and, when they differ, writes the
// new list through the contract's setConfig path, which raises
// the configuration version; every node then picks the list up
// through configuration following. When the lists already match
// it sends nothing. The contract is never redeployed for a list
// change, and nodes never read a local list at runtime: the
// contract stays the one source.
package main

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"flag"
	"fmt"
	"math/big"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethclient"
)

const (
	receiptTimeout  = 180 * time.Second
	receiptInterval = time.Second
	dialTimeout     = 15 * time.Second
)

// deployJSON mirrors the deployment payload document written by
// contract-calls (docker/dist/contract-deploy.json). Only the
// fields this tool consumes are decoded.
type deployJSON struct {
	Contract       string `json:"contract"`
	DeploymentData string `json:"deploymentData"`
}

// callsJSON mirrors the setup document written by a finalize run
// (docker/dist/contract-calls.json).
type callsJSON struct {
	ChainID         json.RawMessage `json:"chainId"`
	Contract        string          `json:"contract"`
	ContractAddress string          `json:"contractAddress"`
	Calls           []callJSON      `json:"calls"`
}

type callJSON struct {
	Label    string `json:"label"`
	Function string `json:"function"`
	To       string `json:"to"`
	Value    string `json:"value"`
	Data     string `json:"data"`
}

// loadKey resolves the signing key from exactly one source: a
// file holding the hex key (--key-file) or an environment
// variable holding it (--key-env). The key material itself never
// appears in any error or output.
func loadKey(keyFile, keyEnv string) (*ecdsa.PrivateKey, error) {
	if (keyFile == "") == (keyEnv == "") {
		return nil, fmt.Errorf("give exactly one key source: --key-file PATH or --key-env VAR")
	}
	var raw string
	if keyFile != "" {
		b, err := os.ReadFile(keyFile)
		if err != nil {
			return nil, fmt.Errorf("reading key file: %w", err)
		}
		raw = strings.TrimSpace(string(b))
	} else {
		v, ok := os.LookupEnv(keyEnv)
		if !ok {
			return nil, fmt.Errorf("environment variable %s (named by --key-env) is not set", keyEnv)
		}
		raw = strings.TrimSpace(v)
	}
	key, err := crypto.HexToECDSA(strings.TrimPrefix(raw, "0x"))
	if err != nil {
		return nil, fmt.Errorf("the key source does not hold a valid private key")
	}
	return key, nil
}

// dialChain connects to the RPC endpoint and verifies that the
// chain it actually serves is the chain the operator named. A
// mismatch refuses before anything is signed or sent.
func dialChain(rpc string, wantChain *big.Int) (*ethclient.Client, error) {
	ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
	defer cancel()
	client, err := ethclient.Dial(rpc)
	if err != nil {
		return nil, fmt.Errorf("connecting to RPC endpoint %s: %w", rpc, err)
	}
	got, err := client.ChainID(ctx)
	if err != nil {
		return nil, fmt.Errorf("reading the chain id from RPC endpoint %s: %w", rpc, err)
	}
	if got.Cmp(wantChain) != 0 {
		return nil, fmt.Errorf("RPC endpoint %s serves chain id %s, but --chain-id names %s; refusing to continue", rpc, got, wantChain)
	}
	return client, nil
}

// sendAndWait signs one transaction from the key's account,
// broadcasts it, and waits for its receipt, which must report
// success. Gas is estimated against the pending state with a
// buffer, priced at the network's suggested legacy gas price.
func sendAndWait(client *ethclient.Client, key *ecdsa.PrivateKey, chainID *big.Int, to *common.Address, value *big.Int, data []byte, what string) (*types.Receipt, error) {
	ctx := context.Background()
	from := crypto.PubkeyToAddress(key.PublicKey)
	nonce, err := client.PendingNonceAt(ctx, from)
	if err != nil {
		return nil, fmt.Errorf("%s: reading the account nonce: %w", what, err)
	}
	gasPrice, err := client.SuggestGasPrice(ctx)
	if err != nil {
		return nil, fmt.Errorf("%s: reading the suggested gas price: %w", what, err)
	}
	msg := ethereum.CallMsg{From: from, To: to, Value: value, Data: data, GasPrice: gasPrice}
	estimate, err := client.EstimateGas(ctx, msg)
	if err != nil {
		return nil, fmt.Errorf("%s: estimating gas: %w", what, err)
	}
	gas := estimate * 120 / 100
	if gas < 21000 {
		gas = 21000
	}
	tx := types.NewTx(&types.LegacyTx{
		Nonce:    nonce,
		To:       to,
		Value:    value,
		Gas:      gas,
		GasPrice: gasPrice,
		Data:     data,
	})
	signed, err := types.SignTx(tx, types.LatestSignerForChainID(chainID), key)
	if err != nil {
		return nil, fmt.Errorf("%s: signing: %w", what, err)
	}
	if err := client.SendTransaction(ctx, signed); err != nil {
		return nil, fmt.Errorf("%s: broadcasting: %w", what, err)
	}
	deadline := time.Now().Add(receiptTimeout)
	for {
		receipt, err := client.TransactionReceipt(ctx, signed.Hash())
		if err == nil {
			if receipt.Status != types.ReceiptStatusSuccessful {
				return nil, fmt.Errorf("%s: transaction %s was mined but failed (status %d)", what, signed.Hash(), receipt.Status)
			}
			return receipt, nil
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("%s: transaction %s not mined within %s", what, signed.Hash(), receiptTimeout)
		}
		time.Sleep(receiptInterval)
	}
}

func parseChainID(s string) (*big.Int, error) {
	v, ok := new(big.Int).SetString(strings.TrimSpace(s), 10)
	if !ok || v.Sign() <= 0 {
		return nil, fmt.Errorf("chain id %q is not a positive decimal integer", s)
	}
	return v, nil
}

func runDeploy(args []string) error {
	fs := flag.NewFlagSet("deploy", flag.ContinueOnError)
	rpc := fs.String("rpc", "", "chain RPC endpoint")
	chainArg := fs.String("chain-id", "", "chain id of the target chain (decimal)")
	payloadPath := fs.String("payload", "", "path to the deployment payload JSON (docker/dist/contract-deploy.json)")
	keyFile := fs.String("key-file", "", "path of a file holding the deployment private key (hex)")
	keyEnv := fs.String("key-env", "", "name of an environment variable holding the deployment private key (hex)")
	envFile := fs.String("env-file", ".env", "env file the finalize step reads; the chain configuration start is written back into it")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *rpc == "" || *chainArg == "" || *payloadPath == "" {
		return fmt.Errorf("--rpc, --chain-id and --payload are all required")
	}
	chainID, err := parseChainID(*chainArg)
	if err != nil {
		return err
	}
	key, err := loadKey(*keyFile, *keyEnv)
	if err != nil {
		return err
	}
	b, err := os.ReadFile(*payloadPath)
	if err != nil {
		return err
	}
	var doc deployJSON
	if err := json.Unmarshal(b, &doc); err != nil {
		return fmt.Errorf("parsing %s: %w", *payloadPath, err)
	}
	data := common.FromHex(doc.DeploymentData)
	if len(data) == 0 {
		return fmt.Errorf("%s carries no deploymentData", *payloadPath)
	}
	client, err := dialChain(*rpc, chainID)
	if err != nil {
		return err
	}
	receipt, err := sendAndWait(client, key, chainID, nil, big.NewInt(0), data, "deploying "+doc.Contract)
	if err != nil {
		return err
	}
	addr := receipt.ContractAddress
	code, err := client.CodeAt(context.Background(), addr, nil)
	if err != nil {
		return fmt.Errorf("reading the code at the deployed address %s: %w", addr.Hex(), err)
	}
	if len(code) == 0 {
		return fmt.Errorf("deployment transaction %s succeeded but no code exists at %s", receipt.TxHash, addr.Hex())
	}
	fmt.Printf("deployed %s at %s (transaction %s)\n", doc.Contract, addr.Hex(), receipt.TxHash)

	// Write the chain configuration start into the env file the
	// finalize step and the manifest rendering consume, so the
	// next step needs no manual editing.
	written, err := writeBackEnv(*envFile, []envKV{
		{"CONTRACT_ADDR", addr.Hex()},
		{"REGISTRY_RPC", *rpc},
		{"CHAIN_ID", chainID.String()},
	})
	if err != nil {
		return err
	}
	for _, kv := range written {
		fmt.Printf("wrote %s=%s to %s\n", kv.key, kv.value, *envFile)
	}
	fmt.Printf("deployment summary: contract %s, address %s, chain id %s\n", doc.Contract, addr.Hex(), chainID)
	return nil
}

func runApply(args []string) error {
	fs := flag.NewFlagSet("apply", flag.ContinueOnError)
	rpc := fs.String("rpc", "", "chain RPC endpoint")
	chainArg := fs.String("chain-id", "", "chain id of the target chain (decimal)")
	callsPath := fs.String("calls", "", "path to the setup calls JSON (docker/dist/contract-calls.json)")
	keyFile := fs.String("key-file", "", "path of a file holding the contract owner's private key (hex)")
	keyEnv := fs.String("key-env", "", "name of an environment variable holding the contract owner's private key (hex)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *rpc == "" || *chainArg == "" || *callsPath == "" {
		return fmt.Errorf("--rpc, --chain-id and --calls are all required")
	}
	chainID, err := parseChainID(*chainArg)
	if err != nil {
		return err
	}
	key, err := loadKey(*keyFile, *keyEnv)
	if err != nil {
		return err
	}
	b, err := os.ReadFile(*callsPath)
	if err != nil {
		return err
	}
	var doc callsJSON
	if err := json.Unmarshal(b, &doc); err != nil {
		return fmt.Errorf("parsing %s: %w", *callsPath, err)
	}
	if err := checkCallsDoc(doc, chainID); err != nil {
		return err
	}
	client, err := dialChain(*rpc, chainID)
	if err != nil {
		return err
	}
	applied := make([]string, 0, len(doc.Calls))
	for i, call := range doc.Calls {
		to := common.HexToAddress(call.To)
		value, ok := new(big.Int).SetString(call.Value, 10)
		if !ok {
			return fmt.Errorf("call %d (%s): value %q is not a decimal integer", i+1, call.Label, call.Value)
		}
		what := fmt.Sprintf("setup call %d of %d (%s)", i+1, len(doc.Calls), call.Label)
		receipt, err := sendAndWait(client, key, chainID, &to, value, common.FromHex(call.Data), what)
		if err != nil {
			return err
		}
		fmt.Printf("applied %s (%s) in transaction %s\n", call.Label, call.Function, receipt.TxHash)
		applied = append(applied, call.Label)
	}
	fmt.Printf("deployment summary: contract %s at %s, chain id %s, %d setup calls applied: %s\n",
		doc.Contract, doc.ContractAddress, chainID, len(applied), strings.Join(applied, ", "))
	return nil
}

// checkCallsDoc verifies that a setup calls document belongs to
// the chain the operator named and that every call in it targets
// the document's own contract.
func checkCallsDoc(doc callsJSON, chainID *big.Int) error {
	docChain, err := parseChainID(string(doc.ChainID))
	if err != nil {
		return fmt.Errorf("the calls document's chain id: %w", err)
	}
	if docChain.Cmp(chainID) != 0 {
		return fmt.Errorf("the calls document is for chain id %s, but --chain-id names %s; refusing to continue", docChain, chainID)
	}
	if !common.IsHexAddress(doc.ContractAddress) {
		return fmt.Errorf("the calls document's contract address %q is not an address", doc.ContractAddress)
	}
	target := common.HexToAddress(doc.ContractAddress)
	for i, call := range doc.Calls {
		if !common.IsHexAddress(call.To) || common.HexToAddress(call.To) != target {
			return fmt.Errorf("call %d (%s) targets %s, not the document's contract %s; refusing to continue", i+1, call.Label, call.To, target.Hex())
		}
		if len(common.FromHex(call.Data)) == 0 {
			return fmt.Errorf("call %d (%s) carries no calldata", i+1, call.Label)
		}
	}
	return nil
}

// Minimal ABI for the node-list update path: the one call it
// sends and the reads that bracket it. Deployment and the setup
// calls move as ready-made calldata and need no ABI.
const registryABI = `[
  {"type":"function","name":"setConfig","stateMutability":"nonpayable","inputs":[{"name":"keys","type":"bytes32[]"},{"name":"values","type":"bytes[]"}],"outputs":[]},
  {"type":"function","name":"getConfig","stateMutability":"view","inputs":[{"name":"key","type":"bytes32"}],"outputs":[{"name":"","type":"bytes"}]},
  {"type":"function","name":"configVersion","stateMutability":"view","inputs":[],"outputs":[{"name":"","type":"uint256"}]},
  {"type":"function","name":"owner","stateMutability":"view","inputs":[],"outputs":[{"name":"","type":"address"}]}
]`

// nodesConfigKey is the contract configuration key the node
// list lives under.
var nodesConfigKey = crypto.Keccak256Hash([]byte("ratls.config.nodes"))

// nodeListEntry is one node-list entry: the unique node id and
// the raft address peers dial. The same shape is the .env NODES
// value and the ratls.config.nodes contract value.
type nodeListEntry struct {
	ID   string `json:"id"`
	Raft string `json:"raft"`
}

// parseNodeList validates a node list and renders it in the
// canonical shape the contract stores: a JSON array of {"id",
// "raft"} entries. Every entry must carry both fields, and ids
// must be unique. It mirrors the validation contract-calls
// applies when it renders the initial setup calls, so a list
// accepted at deployment time is accepted here too.
func parseNodeList(s string) ([]byte, []nodeListEntry, error) {
	var list []nodeListEntry
	if err := json.Unmarshal([]byte(s), &list); err != nil {
		return nil, nil, fmt.Errorf("the node list is not a JSON array of {\"id\", \"raft\"} entries: %w", err)
	}
	if len(list) == 0 {
		return nil, nil, fmt.Errorf("the node list is empty; name at least one node")
	}
	seen := map[string]bool{}
	for _, e := range list {
		if e.ID == "" {
			return nil, nil, fmt.Errorf("node list entry with raft address %q carries no id; every entry needs a unique id and a raft address", e.Raft)
		}
		if e.Raft == "" {
			return nil, nil, fmt.Errorf("node list entry %q carries no raft address; every entry needs a unique id and a raft address", e.ID)
		}
		if seen[e.ID] {
			return nil, nil, fmt.Errorf("node list carries the id %q twice; ids must be unique", e.ID)
		}
		seen[e.ID] = true
	}
	canonical, err := json.Marshal(list)
	if err != nil {
		return nil, nil, err
	}
	return canonical, list, nil
}

// nodeListsMatch reports whether two node lists carry the same
// entries, regardless of order: the list is a set of nodes, and
// a pure reordering is not a change worth a new configuration
// version.
func nodeListsMatch(a, b []nodeListEntry) bool {
	if len(a) != len(b) {
		return false
	}
	sorted := func(list []nodeListEntry) []nodeListEntry {
		out := append([]nodeListEntry(nil), list...)
		sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
		return out
	}
	as, bs := sorted(a), sorted(b)
	for i := range as {
		if as[i] != bs[i] {
			return false
		}
	}
	return true
}

// readEnvValue returns the value of one KEY= line in an env
// file, or "" when the key is absent. One pair of surrounding
// double quotes is stripped, and escaped double quotes are
// unescaped: the env file is sourced as shell by the build
// scripts, so a value carrying JSON (the NODES list) is written
// with its double quotes escaped, exactly as the template
// writes it, and this reader must hand back the value the
// shell would produce.
func readEnvValue(path, key string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, key+"=") {
			continue
		}
		v := strings.TrimSpace(strings.TrimPrefix(line, key+"="))
		if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
			v = v[1 : len(v)-1]
		}
		return strings.ReplaceAll(v, `\"`, `"`), nil
	}
	return "", nil
}

// callView performs one eth_call against the registry and
// unpacks one return value.
func callView(client *ethclient.Client, parsed abi.ABI, contract common.Address, method string, args ...interface{}) (interface{}, error) {
	data, err := parsed.Pack(method, args...)
	if err != nil {
		return nil, fmt.Errorf("encoding the %s call: %w", method, err)
	}
	out, err := client.CallContract(context.Background(), ethereum.CallMsg{To: &contract, Data: data}, nil)
	if err != nil {
		return nil, fmt.Errorf("calling %s on %s: %w", method, contract.Hex(), err)
	}
	res, err := parsed.Unpack(method, out)
	if err != nil {
		return nil, fmt.Errorf("decoding the %s result: %w", method, err)
	}
	if len(res) != 1 {
		return nil, fmt.Errorf("the %s call returned %d values, expected 1", method, len(res))
	}
	return res[0], nil
}

func runUpdateNodes(args []string) error {
	fs := flag.NewFlagSet("update-nodes", flag.ContinueOnError)
	keyFile := fs.String("key-file", "", "path of a file holding the contract owner's private key (hex)")
	keyEnv := fs.String("key-env", "", "name of an environment variable holding the contract owner's private key (hex)")
	envFile := fs.String("env-file", ".env", "env file holding REGISTRY_RPC, CHAIN_ID, CONTRACT_ADDR and the NODES list")
	if err := fs.Parse(args); err != nil {
		return err
	}
	key, err := loadKey(*keyFile, *keyEnv)
	if err != nil {
		return err
	}
	rpc, err := readEnvValue(*envFile, "REGISTRY_RPC")
	if err != nil {
		return err
	}
	chainArg, err := readEnvValue(*envFile, "CHAIN_ID")
	if err != nil {
		return err
	}
	addrArg, err := readEnvValue(*envFile, "CONTRACT_ADDR")
	if err != nil {
		return err
	}
	nodesArg, err := readEnvValue(*envFile, "NODES")
	if err != nil {
		return err
	}
	if rpc == "" || chainArg == "" || addrArg == "" {
		return fmt.Errorf("%s must carry REGISTRY_RPC, CHAIN_ID and CONTRACT_ADDR (run deploy first); one or more are missing", *envFile)
	}
	if !common.IsHexAddress(addrArg) || common.HexToAddress(addrArg) == (common.Address{}) {
		return fmt.Errorf("%s carries CONTRACT_ADDR %q, which names no deployed contract; run deploy first", *envFile, addrArg)
	}
	contract := common.HexToAddress(addrArg)
	chainID, err := parseChainID(chainArg)
	if err != nil {
		return fmt.Errorf("%s: CHAIN_ID: %w", *envFile, err)
	}
	if nodesArg == "" {
		return fmt.Errorf("%s carries no NODES entry; there is no node list to write", *envFile)
	}
	canonical, wantList, err := parseNodeList(nodesArg)
	if err != nil {
		return fmt.Errorf("%s: NODES: %w", *envFile, err)
	}
	parsed, err := abi.JSON(strings.NewReader(registryABI))
	if err != nil {
		return err
	}
	client, err := dialChain(rpc, chainID)
	if err != nil {
		return err
	}
	// setConfig is restricted to the contract owner (or a
	// passkey call); refuse up front, naming the mismatch,
	// instead of broadcasting a transaction that can only fail.
	ownerRes, err := callView(client, parsed, contract, "owner")
	if err != nil {
		return err
	}
	owner, ok := ownerRes.(common.Address)
	if !ok {
		return fmt.Errorf("the owner call returned %T, expected an address", ownerRes)
	}
	from := crypto.PubkeyToAddress(key.PublicKey)
	if owner != from {
		return fmt.Errorf("the key belongs to %s, but the contract at %s is owned by %s; the node list can only be updated with the owner's key", from.Hex(), contract.Hex(), owner.Hex())
	}
	versionRes, err := callView(client, parsed, contract, "configVersion")
	if err != nil {
		return err
	}
	versionBefore, ok := versionRes.(*big.Int)
	if !ok {
		return fmt.Errorf("the configVersion call returned %T, expected an integer", versionRes)
	}
	currentRes, err := callView(client, parsed, contract, "getConfig", nodesConfigKey)
	if err != nil {
		return err
	}
	current, ok := currentRes.([]byte)
	if !ok {
		return fmt.Errorf("the getConfig call returned %T, expected bytes", currentRes)
	}
	if len(current) > 0 {
		_, currentList, err := parseNodeList(string(current))
		if err != nil {
			return fmt.Errorf("the contract's current node list does not parse (%v); refusing to overwrite it sight unseen: %s", err, current)
		}
		if nodeListsMatch(currentList, wantList) {
			fmt.Printf("the node list in %s already matches the contract at %s (configuration version %s); nothing sent\n", *envFile, contract.Hex(), versionBefore)
			return nil
		}
	}
	data, err := parsed.Pack("setConfig", [][32]byte{nodesConfigKey}, [][]byte{canonical})
	if err != nil {
		return fmt.Errorf("encoding the setConfig call: %w", err)
	}
	receipt, err := sendAndWait(client, key, chainID, &contract, big.NewInt(0), data, "updating ratls.config.nodes")
	if err != nil {
		return err
	}
	// Read back: the stored list must be the env file's list,
	// and the configuration version must have moved.
	afterRes, err := callView(client, parsed, contract, "getConfig", nodesConfigKey)
	if err != nil {
		return err
	}
	after, ok := afterRes.([]byte)
	if !ok {
		return fmt.Errorf("the getConfig call returned %T, expected bytes", afterRes)
	}
	_, afterList, err := parseNodeList(string(after))
	if err != nil {
		return fmt.Errorf("the node list read back after the update does not parse: %w", err)
	}
	if !nodeListsMatch(afterList, wantList) {
		return fmt.Errorf("the node list read back after the update (%s) is not the list in %s (%s)", after, *envFile, canonical)
	}
	versionAfterRes, err := callView(client, parsed, contract, "configVersion")
	if err != nil {
		return err
	}
	versionAfter, ok := versionAfterRes.(*big.Int)
	if !ok {
		return fmt.Errorf("the configVersion call returned %T, expected an integer", versionAfterRes)
	}
	if versionAfter.Cmp(versionBefore) <= 0 {
		return fmt.Errorf("the configuration version did not increase (was %s, is %s)", versionBefore, versionAfter)
	}
	fmt.Printf("updated ratls.config.nodes at %s in transaction %s: %d entries, configuration version %s -> %s\n",
		contract.Hex(), receipt.TxHash, len(wantList), versionBefore, versionAfter)
	return nil
}

type envKV struct {
	key, value string
}

// writeBackEnv sets each key in the env file the finalize step
// reads: an existing KEY= line is replaced in place, a missing
// key is appended. Running it again with the same values leaves
// the file unchanged. It returns the pairs it set, in order.
func writeBackEnv(path string, pairs []envKV) ([]envKV, error) {
	content := ""
	if b, err := os.ReadFile(path); err == nil {
		content = string(b)
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	lines := []string{}
	if content != "" {
		lines = strings.Split(strings.TrimSuffix(content, "\n"), "\n")
	}
	for _, kv := range pairs {
		replaced := false
		for i, line := range lines {
			if strings.HasPrefix(line, kv.key+"=") {
				lines[i] = kv.key + "=" + kv.value
				replaced = true
				break
			}
		}
		if !replaced {
			lines = append(lines, kv.key+"="+kv.value)
		}
	}
	out := strings.Join(lines, "\n") + "\n"
	if err := os.WriteFile(path, []byte(out), 0644); err != nil {
		return nil, fmt.Errorf("writing %s: %w", path, err)
	}
	return pairs, nil
}

func main() {
	var err error
	switch {
	case len(os.Args) >= 2 && os.Args[1] == "deploy":
		err = runDeploy(os.Args[2:])
	case len(os.Args) >= 2 && os.Args[1] == "apply":
		err = runApply(os.Args[2:])
	case len(os.Args) >= 2 && os.Args[1] == "update-nodes":
		err = runUpdateNodes(os.Args[2:])
	default:
		err = fmt.Errorf("usage: contract-deploy deploy|apply|update-nodes [flags]")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "contract-deploy:", err)
		os.Exit(1)
	}
}
