package main

import (
	"bytes"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

// roundTrip marshals a document to JSON and back, so the tests
// assert on exactly what the tool prints.
func roundTrip[T any](t *testing.T, doc *T) T {
	t.Helper()
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var out T
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	return out
}

// decodeCall resolves the method a calldata payload invokes and
// unpacks its arguments.
func decodeCall(t *testing.T, parsed abi.ABI, dataHex string) (abi.Method, []interface{}) {
	t.Helper()
	data := common.FromHex(dataHex)
	if len(data) < 4 {
		t.Fatalf("calldata too short: %d bytes", len(data))
	}
	for _, m := range parsed.Methods {
		if bytes.Equal(data[:4], m.ID) {
			args, err := m.Inputs.Unpack(data[4:])
			if err != nil {
				t.Fatalf("unpack %s: %v", m.Name, err)
			}
			return m, args
		}
	}
	t.Fatalf("no method matches selector %x", data[:4])
	return abi.Method{}, nil
}

func TestDeploymentPayload(t *testing.T) {
	artifact := []byte(`{"bytecode":"0x60006000"}`)
	version := big.NewInt(7)
	doc, err := deploymentPayload(artifact, version)
	if err != nil {
		t.Fatalf("deploymentPayload: %v", err)
	}
	out := roundTrip(t, doc)

	if out.Contract != "MeasurementRegistry" {
		t.Errorf("contract = %q", out.Contract)
	}
	if out.Function != "constructor(uint256)" {
		t.Errorf("function = %q", out.Function)
	}
	if out.Description == "" {
		t.Error("description is empty")
	}
	if got := string(out.Parameters.InitialConfigVersion); got != "7" {
		t.Errorf("parameters.initialConfigVersion = %s, want 7", got)
	}
	if got := string(out.InitialConfigVersion); got != "7" {
		t.Errorf("initialConfigVersion = %s, want 7", got)
	}
	if out.Bytecode != "0x60006000" {
		t.Errorf("bytecode = %q", out.Bytecode)
	}

	// The deployment data is the bytecode followed by the
	// ABI-encoded constructor argument; decode the argument back
	// and check it against the annotated value.
	parsed, err := parseABI()
	if err != nil {
		t.Fatal(err)
	}
	data := common.FromHex(out.DeploymentData)
	code := common.FromHex(out.Bytecode)
	if !bytes.HasPrefix(data, code) {
		t.Fatalf("deployment data does not start with the bytecode")
	}
	args, err := parsed.Constructor.Inputs.Unpack(data[len(code):])
	if err != nil {
		t.Fatalf("unpack constructor arguments: %v", err)
	}
	if len(args) != 1 {
		t.Fatalf("constructor arguments = %d, want 1", len(args))
	}
	decoded, ok := args[0].(*big.Int)
	if !ok {
		t.Fatalf("constructor argument type %T, want *big.Int", args[0])
	}
	if decoded.Cmp(version) != 0 {
		t.Errorf("decoded initialConfigVersion = %s, want %s", decoded, version)
	}
	if string(out.Parameters.InitialConfigVersion) != decoded.String() {
		t.Errorf("annotated initialConfigVersion = %s, decoded = %s",
			out.Parameters.InitialConfigVersion, decoded)
	}
}

func TestSetupCalls(t *testing.T) {
	var m1, m2 [32]byte
	for i := range m1 {
		m1[i] = byte(i + 1)
		m2[i] = byte(0xa0 + i)
	}
	measurements := [][32]byte{m1, m2}
	chainID := big.NewInt(31337)
	entries, err := setupEntries(
		"http://127.0.0.1:8545", chainID, `["ratls-node:4002"]`,
		`{"allowedStatuses":["UpToDate"],"qeAllowedStatuses":["UpToDate"]}`,
		"time.google.com, time.cloudflare.com",
		"https://api.trustedservices.intel.com",
		"https://api.trustedservices.intel.com/sgx/certification/v4/",
		"ecdsa_secp384r1_sha384",
	)
	if err != nil {
		t.Fatalf("setupEntries: %v", err)
	}
	if len(entries) != 8 {
		t.Fatalf("entries = %d, want 8", len(entries))
	}
	addr := common.HexToAddress("0x1111111111111111111111111111111111111111")
	doc, err := setupCalls(addr, chainID, measurements, entries)
	if err != nil {
		t.Fatalf("setupCalls: %v", err)
	}
	out := roundTrip(t, doc)

	if got := string(out.ChainID); got != "31337" {
		t.Errorf("chainId = %s, want 31337", got)
	}
	if out.Contract != "MeasurementRegistry" || out.ContractAddress != addr.Hex() {
		t.Errorf("contract = %q at %q", out.Contract, out.ContractAddress)
	}
	if len(out.Calls) != 2 {
		t.Fatalf("calls = %d, want 2", len(out.Calls))
	}

	parsed, err := parseABI()
	if err != nil {
		t.Fatal(err)
	}

	// First call: addNodeMeasurements. The measurements decoded
	// from the data field must equal the annotated measurements.
	add := out.Calls[0]
	if add.Function != "addNodeMeasurements(bytes32[])" {
		t.Errorf("add function = %q", add.Function)
	}
	if add.Description == "" || add.To != addr.Hex() || add.Value != "0" {
		t.Errorf("add call annotation incomplete: %+v", add)
	}
	method, args := decodeCall(t, parsed, add.Data)
	if method.Name != "addNodeMeasurements" {
		t.Fatalf("decoded method = %s", method.Name)
	}
	decodedMs, ok := args[0].([][32]byte)
	if !ok {
		t.Fatalf("decoded measurements type %T", args[0])
	}
	if !reflect.DeepEqual(decodedMs, measurements) {
		t.Errorf("decoded measurements differ from the inputs")
	}
	addParams, ok := add.Parameters.(map[string]interface{})
	if !ok {
		t.Fatalf("add parameters type %T", add.Parameters)
	}
	shownMs, ok := addParams["measurements"].([]interface{})
	if !ok || len(shownMs) != len(decodedMs) {
		t.Fatalf("annotated measurements = %v", addParams["measurements"])
	}
	for i, shown := range shownMs {
		want := "0x" + common.Bytes2Hex(decodedMs[i][:])
		if shown != want {
			t.Errorf("annotated measurement %d = %v, decoded = %s", i, shown, want)
		}
	}

	// Second call: setConfig. The keys and values decoded from
	// the data field must equal the annotated entries.
	set := out.Calls[1]
	if set.Function != "setConfig(bytes32[],bytes[])" {
		t.Errorf("set function = %q", set.Function)
	}
	method, args = decodeCall(t, parsed, set.Data)
	if method.Name != "setConfig" {
		t.Fatalf("decoded method = %s", method.Name)
	}
	decodedKeys, ok := args[0].([][32]byte)
	if !ok {
		t.Fatalf("decoded keys type %T", args[0])
	}
	decodedValues, ok := args[1].([][]byte)
	if !ok {
		t.Fatalf("decoded values type %T", args[1])
	}
	setParams, ok := set.Parameters.(map[string]interface{})
	if !ok {
		t.Fatalf("set parameters type %T", set.Parameters)
	}
	shownEntries, ok := setParams["entries"].([]interface{})
	if !ok || len(shownEntries) != len(decodedKeys) {
		t.Fatalf("annotated entries = %v", setParams["entries"])
	}
	for i, raw := range shownEntries {
		shown, ok := raw.(map[string]interface{})
		if !ok {
			t.Fatalf("annotated entry %d type %T", i, raw)
		}
		if shown["keyHash"] != "0x"+common.Bytes2Hex(decodedKeys[i][:]) {
			t.Errorf("entry %d: annotated keyHash %v, decoded key %x", i, shown["keyHash"], decodedKeys[i])
		}
		name, _ := shown["key"].(string)
		if crypto.Keccak256Hash([]byte(name)) != decodedKeys[i] {
			t.Errorf("entry %d: annotated key %q does not hash to the decoded key", i, name)
		}
		want := string(decodedValues[i])
		if name == "ratls.config.chainId" {
			want = new(big.Int).SetBytes(decodedValues[i]).String()
		}
		if shown["value"] != want {
			t.Errorf("entry %d (%s): annotated value %v, decoded %q", i, name, shown["value"], want)
		}
	}

	// The node list entry carries the nodes in the readers'
	// JSON shape: a list of raft address strings.
	for _, e := range entries {
		if e.name == "ratls.config.nodes" && string(e.value) != `["ratls-node:4002"]` {
			t.Errorf("nodes entry = %s", e.value)
		}
		if e.name == "ratls.config.ntpServers" && string(e.value) != `["time.google.com","time.cloudflare.com"]` {
			t.Errorf("ntpServers entry = %s", e.value)
		}
	}
}

func TestSetupEntriesSkipEmpty(t *testing.T) {
	chainID := big.NewInt(1)
	entries, err := setupEntries("https://rpc.example", chainID, `["node:4002"]`, "", "", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 3 {
		t.Fatalf("entries = %d, want 3 (rpc, chainId, nodes)", len(entries))
	}
	for _, e := range entries {
		if len(e.value) == 0 {
			t.Errorf("entry %s written empty", e.name)
		}
		if e.name == "ratls.config.oidcSigningAlg" {
			t.Errorf("an empty signing algorithm input wrote the entry")
		}
	}
	entries, err = setupEntries("", chainID, "", "", "", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].name != "ratls.config.chainId" {
		t.Fatalf("entries = %+v, want only the chain id", entries)
	}
}

// The signing algorithm entry carries the TLS-standard name
// verbatim, and a name outside the set (a JOSE name included)
// is refused here, by the tool, with the expected set named.
func TestSetupEntriesOIDCSigningAlg(t *testing.T) {
	chainID := big.NewInt(1)
	entries, err := setupEntries("", chainID, "", "", "", "", "", "mldsa65")
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, e := range entries {
		if e.name == "ratls.config.oidcSigningAlg" {
			found = true
			if string(e.value) != "mldsa65" {
				t.Errorf("entry value = %q, want mldsa65", e.value)
			}
		}
	}
	if !found {
		t.Fatalf("entries = %+v, want the signing algorithm entry", entries)
	}
	for _, bad := range []string{"ES256", "RS256", "ML-DSA-65", "ed25519"} {
		if _, err := setupEntries("", chainID, "", "", "", "", "", bad); err == nil {
			t.Errorf("setupEntries with %q: no error, want a refusal", bad)
		} else if !strings.Contains(err.Error(), "ecdsa_secp256r1_sha256") {
			t.Errorf("setupEntries with %q: error %q does not name the expected set", bad, err)
		}
	}
}

func TestParseNodeList(t *testing.T) {
	out, err := parseNodeList(`["a:4002","b:4002"]`)
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != `["a:4002","b:4002"]` {
		t.Errorf("canonical form = %s", out)
	}
	for _, bad := range []string{
		`[]`,                  // empty
		`"a:4002"`,            // not an array
		`[""]`,                // empty entry
		`["a:4002","a:4002"]`, // duplicate address
		`[{"raft":"a:4002"}]`, // entries are addresses, not objects
		`not json`,
	} {
		if _, err := parseNodeList(bad); err == nil {
			t.Errorf("%s: want an error", bad)
		}
	}
}

func TestLoginKeyCalls(t *testing.T) {
	var h1, h2, h3 [32]byte
	for i := range h1 {
		h1[i] = byte(i + 1)
		h2[i] = byte(0x40 + i)
		h3[i] = byte(0x80 + i)
	}
	hexOf := func(h [32]byte) string { return "0x" + common.Bytes2Hex(h[:]) }
	keys := []loginKeyInput{
		{PubKeyHash: hexOf(h1), KeyType: "ed25519", KemTypes: []string{"X25519MLKEM768"}},
		{PubKeyHash: hexOf(h2), KeyType: "mldsa65", KemTypes: []string{"X25519MLKEM768", "SecP256r1MLKEM768"}},
	}
	addr := common.HexToAddress("0x2222222222222222222222222222222222222222")
	doc, err := loginKeyCalls(addr, big.NewInt(31337), keys, []string{hexOf(h3)})
	if err != nil {
		t.Fatalf("loginKeyCalls: %v", err)
	}
	out := roundTrip(t, doc)
	if len(out.Calls) != 2 {
		t.Fatalf("calls = %d, want 2", len(out.Calls))
	}
	parsed, err := parseABI()
	if err != nil {
		t.Fatal(err)
	}

	// First call: setLoginKeys. The hashes, types and lists
	// decoded from the data field must equal the annotated keys.
	set := out.Calls[0]
	if set.Function != "setLoginKeys(bytes32[],string[],string[][])" {
		t.Errorf("set function = %q", set.Function)
	}
	if set.Description == "" || set.To != addr.Hex() || set.Value != "0" {
		t.Errorf("set call annotation incomplete: %+v", set)
	}
	method, args := decodeCall(t, parsed, set.Data)
	if method.Name != "setLoginKeys" {
		t.Fatalf("decoded method = %s", method.Name)
	}
	decodedHashes, ok := args[0].([][32]byte)
	if !ok {
		t.Fatalf("decoded hashes type %T", args[0])
	}
	if !reflect.DeepEqual(decodedHashes, [][32]byte{h1, h2}) {
		t.Errorf("decoded hashes differ from the inputs")
	}
	decodedTypes, ok := args[1].([]string)
	if !ok || !reflect.DeepEqual(decodedTypes, []string{"ed25519", "mldsa65"}) {
		t.Errorf("decoded key types = %v", args[1])
	}
	decodedKems, ok := args[2].([][]string)
	if !ok || !reflect.DeepEqual(decodedKems, [][]string{{"X25519MLKEM768"}, {"X25519MLKEM768", "SecP256r1MLKEM768"}}) {
		t.Errorf("decoded kem types = %v", args[2])
	}
	setParams, ok := set.Parameters.(map[string]interface{})
	if !ok {
		t.Fatalf("set parameters type %T", set.Parameters)
	}
	shownKeys, ok := setParams["keys"].([]interface{})
	if !ok || len(shownKeys) != 2 {
		t.Fatalf("annotated keys = %v", setParams["keys"])
	}
	for i, raw := range shownKeys {
		shown, ok := raw.(map[string]interface{})
		if !ok {
			t.Fatalf("annotated key %d type %T", i, raw)
		}
		if shown["pubKeyHash"] != hexOf(decodedHashes[i]) {
			t.Errorf("key %d: annotated hash %v, decoded %s", i, shown["pubKeyHash"], hexOf(decodedHashes[i]))
		}
		if shown["keyType"] != decodedTypes[i] {
			t.Errorf("key %d: annotated type %v, decoded %s", i, shown["keyType"], decodedTypes[i])
		}
	}

	// Second call: removeLoginKeys with exactly the removed hash.
	rem := out.Calls[1]
	if rem.Function != "removeLoginKeys(bytes32[])" {
		t.Errorf("remove function = %q", rem.Function)
	}
	method, args = decodeCall(t, parsed, rem.Data)
	if method.Name != "removeLoginKeys" {
		t.Fatalf("decoded method = %s", method.Name)
	}
	decodedRemoved, ok := args[0].([][32]byte)
	if !ok || !reflect.DeepEqual(decodedRemoved, [][32]byte{h3}) {
		t.Errorf("decoded removals = %v", args[0])
	}
}

// TestLoginKeyCallsSecp256k1 checks that the login-keys
// document accepts the secp256k1 login key types and the ECDH
// negotiation types verbatim: the contract records type names
// as the strings it is given, so the tool's own validation
// (non-empty names, non-empty lists) is the only gate, and the
// decoded call must carry the names exactly as input.
func TestLoginKeyCallsSecp256k1(t *testing.T) {
	var h1, h2 [32]byte
	for i := range h1 {
		h1[i] = byte(0xa0 + i)
		h2[i] = byte(0xc0 + i)
	}
	hexOf := func(h [32]byte) string { return "0x" + common.Bytes2Hex(h[:]) }
	keys := []loginKeyInput{
		{PubKeyHash: hexOf(h1), KeyType: "ecdsa_secp256k1_sha256", KemTypes: []string{"secp256k1", "X25519MLKEM768"}},
		{PubKeyHash: hexOf(h2), KeyType: "ecdsa_secp256k1_personal_sign", KemTypes: []string{"secp256r1"}},
	}
	addr := common.HexToAddress("0x2222222222222222222222222222222222222222")
	doc, err := loginKeyCalls(addr, big.NewInt(31337), keys, nil)
	if err != nil {
		t.Fatalf("loginKeyCalls: %v", err)
	}
	out := roundTrip(t, doc)
	if len(out.Calls) != 1 {
		t.Fatalf("calls = %d, want 1", len(out.Calls))
	}
	parsed, err := parseABI()
	if err != nil {
		t.Fatal(err)
	}
	method, args := decodeCall(t, parsed, out.Calls[0].Data)
	if method.Name != "setLoginKeys" {
		t.Fatalf("decoded method = %s", method.Name)
	}
	decodedTypes, ok := args[1].([]string)
	if !ok || !reflect.DeepEqual(decodedTypes, []string{"ecdsa_secp256k1_sha256", "ecdsa_secp256k1_personal_sign"}) {
		t.Errorf("decoded key types = %v", args[1])
	}
	decodedKems, ok := args[2].([][]string)
	if !ok || !reflect.DeepEqual(decodedKems, [][]string{{"secp256k1", "X25519MLKEM768"}, {"secp256r1"}}) {
		t.Errorf("decoded kem types = %v", args[2])
	}
}

func TestLoginKeyCallsValidation(t *testing.T) {
	addr := common.HexToAddress("0x2222222222222222222222222222222222222222")
	chainID := big.NewInt(1)
	good := "0x" + strings.Repeat("ab", 32)
	for name, tc := range map[string]struct {
		keys   []loginKeyInput
		remove []string
	}{
		"nothing to do":      {},
		"zero hash":          {keys: []loginKeyInput{{PubKeyHash: "0x" + strings.Repeat("00", 32), KeyType: "ed25519", KemTypes: []string{"X25519MLKEM768"}}}},
		"short hash":         {keys: []loginKeyInput{{PubKeyHash: "0x1234", KeyType: "ed25519", KemTypes: []string{"X25519MLKEM768"}}}},
		"empty key type":     {keys: []loginKeyInput{{PubKeyHash: good, KemTypes: []string{"X25519MLKEM768"}}}},
		"no kem types":       {keys: []loginKeyInput{{PubKeyHash: good, KeyType: "ed25519"}}},
		"empty kem type":     {keys: []loginKeyInput{{PubKeyHash: good, KeyType: "ed25519", KemTypes: []string{""}}}},
		"remove a zero hash": {remove: []string{"0x" + strings.Repeat("00", 32)}},
	} {
		if _, err := loginKeyCalls(addr, chainID, tc.keys, tc.remove); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestReadMeasurements(t *testing.T) {
	path := filepath.Join(t.TempDir(), "measurements.json")
	hex := "0x" + strings.Repeat("ab", 32)
	if err := os.WriteFile(path, []byte(`{"node": "`+hex+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	ms, err := readMeasurements(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) != 1 || "0x"+common.Bytes2Hex(ms[0][:]) != hex {
		t.Errorf("measurements = %x, want %s", ms, hex)
	}
	if err := os.WriteFile(path, []byte(`{"node": "0x1234"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readMeasurements(path); err == nil {
		t.Error("short measurement accepted, want an error")
	}
}
