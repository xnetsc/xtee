package main

import (
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A throwaway test key (the well-known Hardhat account 0 key is
// used across this repository's test material; it holds no funds
// anywhere that matters). Tests only check that key material is
// accepted or refused, never what it is.
const testKeyHex = "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"

func TestLoadKeySources(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "key")
	if err := os.WriteFile(keyPath, []byte("0x"+testKeyHex+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadKey(keyPath, ""); err != nil {
		t.Errorf("key file: %v", err)
	}
	t.Setenv("CONTRACT_DEPLOY_TEST_KEY", testKeyHex)
	if _, err := loadKey("", "CONTRACT_DEPLOY_TEST_KEY"); err != nil {
		t.Errorf("key env: %v", err)
	}
	if _, err := loadKey(keyPath, "CONTRACT_DEPLOY_TEST_KEY"); err == nil {
		t.Error("both sources given: want an error")
	}
	if _, err := loadKey("", ""); err == nil {
		t.Error("no source given: want an error")
	}
	if _, err := loadKey("", "CONTRACT_DEPLOY_TEST_UNSET"); err == nil {
		t.Error("unset env var: want an error")
	}
	badPath := filepath.Join(dir, "bad")
	if err := os.WriteFile(badPath, []byte("not a key"), 0600); err != nil {
		t.Fatal(err)
	}
	_, err := loadKey(badPath, "")
	if err == nil {
		t.Fatal("invalid key material: want an error")
	}
	if strings.Contains(err.Error(), "not a key") {
		t.Errorf("error leaks key material: %v", err)
	}
}

func TestWriteBackEnv(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".env")
	initial := "# comment\nCONTRACT_ADDR=0x0000000000000000000000000000000000000001\nCHAIN_ID=31337\n"
	if err := os.WriteFile(path, []byte(initial), 0644); err != nil {
		t.Fatal(err)
	}
	pairs := []envKV{
		{"CONTRACT_ADDR", "0x5FbDB2315678afecb367f032d93F642f64180aa3"},
		{"REGISTRY_RPC", "http://127.0.0.1:8545"},
		{"CHAIN_ID", "31337"},
	}
	if _, err := writeBackEnv(path, pairs); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	got := string(b)
	for _, want := range []string{
		"CONTRACT_ADDR=0x5FbDB2315678afecb367f032d93F642f64180aa3\n",
		"REGISTRY_RPC=http://127.0.0.1:8545\n",
		"CHAIN_ID=31337\n",
		"# comment\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("written env file is missing %q:\n%s", want, got)
		}
	}
	if strings.Count(got, "CONTRACT_ADDR=") != 1 || strings.Count(got, "CHAIN_ID=") != 1 {
		t.Errorf("keys duplicated:\n%s", got)
	}
	// Idempotent: a second identical write-back changes nothing.
	if _, err := writeBackEnv(path, pairs); err != nil {
		t.Fatal(err)
	}
	b2, _ := os.ReadFile(path)
	if string(b2) != got {
		t.Errorf("second write-back changed the file:\n%s\n---\n%s", got, b2)
	}
}

func TestWriteBackEnvCreates(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".env")
	if _, err := writeBackEnv(path, []envKV{{"CONTRACT_ADDR", "0x5FbDB2315678afecb367f032d93F642f64180aa3"}}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	if string(b) != "CONTRACT_ADDR=0x5FbDB2315678afecb367f032d93F642f64180aa3\n" {
		t.Errorf("created file = %q", b)
	}
}

func TestCheckCallsDoc(t *testing.T) {
	addr := "0x5FbDB2315678afecb367f032d93F642f64180aa3"
	doc := callsJSON{
		ChainID:         []byte("31337"),
		Contract:        "MeasurementRegistry",
		ContractAddress: addr,
		Calls: []callJSON{
			{Label: "addNodeMeasurements", To: addr, Value: "0", Data: "0x1234"},
		},
	}
	if err := checkCallsDoc(doc, big.NewInt(31337)); err != nil {
		t.Errorf("valid document refused: %v", err)
	}
	if err := checkCallsDoc(doc, big.NewInt(1)); err == nil {
		t.Error("chain mismatch: want an error")
	}
	bad := doc
	bad.Calls = []callJSON{{Label: "x", To: "0x0000000000000000000000000000000000000001", Value: "0", Data: "0x1234"}}
	if err := checkCallsDoc(bad, big.NewInt(31337)); err == nil {
		t.Error("foreign target: want an error")
	}
	empty := doc
	empty.Calls = []callJSON{{Label: "x", To: addr, Value: "0", Data: "0x"}}
	if err := checkCallsDoc(empty, big.NewInt(31337)); err == nil {
		t.Error("empty calldata: want an error")
	}
}

func TestReadEnvValue(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/.env"
	content := "# comment\nREGISTRY_RPC=http://127.0.0.1:8545\nCHAIN_ID=31337\n" +
		"NODES=[{\\\"id\\\":\\\"node-1\\\",\\\"raft\\\":\\\"node-1:4002\\\"}]\nQUOTED=\"some value\"\n"
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]string{
		"REGISTRY_RPC": "http://127.0.0.1:8545",
		"CHAIN_ID":     "31337",
		"NODES":        `[{"id":"node-1","raft":"node-1:4002"}]`,
		"QUOTED":       "some value",
		"ABSENT":       "",
	} {
		got, err := readEnvValue(path, key)
		if err != nil {
			t.Fatalf("readEnvValue(%s): %v", key, err)
		}
		if got != want {
			t.Errorf("readEnvValue(%s) = %q, want %q", key, got, want)
		}
	}
}

func TestParseNodeListDeploy(t *testing.T) {
	canonical, list, err := parseNodeList(`[{"id":"node-1","raft":"node-1:4002"},{"id":"node-2","raft":"node-2:4002"}]`)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || string(canonical) != `[{"id":"node-1","raft":"node-1:4002"},{"id":"node-2","raft":"node-2:4002"}]` {
		t.Errorf("canonical = %s, list = %v", canonical, list)
	}
	for _, bad := range []string{
		`[]`,
		`[{"raft":"node-1:4002"}]`,
		`[{"id":"node-1"}]`,
		`[{"id":"node-1","raft":"a:4002"},{"id":"node-1","raft":"b:4002"}]`,
		`not json`,
	} {
		if _, _, err := parseNodeList(bad); err == nil {
			t.Errorf("parseNodeList(%s) succeeded, want refusal", bad)
		}
	}
}

func TestNodeListsMatch(t *testing.T) {
	a := []nodeListEntry{{ID: "node-1", Raft: "node-1:4002"}, {ID: "node-2", Raft: "node-2:4002"}}
	sameReordered := []nodeListEntry{{ID: "node-2", Raft: "node-2:4002"}, {ID: "node-1", Raft: "node-1:4002"}}
	if !nodeListsMatch(a, sameReordered) {
		t.Error("reordered same entries must match")
	}
	changed := []nodeListEntry{{ID: "node-1", Raft: "node-1:4002"}, {ID: "node-2", Raft: "other:4002"}}
	if nodeListsMatch(a, changed) {
		t.Error("a changed raft address must not match")
	}
	added := append(append([]nodeListEntry(nil), a...), nodeListEntry{ID: "node-3", Raft: "node-3:4002"})
	if nodeListsMatch(a, added) {
		t.Error("an added entry must not match")
	}
}

func TestParseChainID(t *testing.T) {
	if v, err := parseChainID("31337"); err != nil || v.Int64() != 31337 {
		t.Errorf("31337: %v %v", v, err)
	}
	for _, bad := range []string{"", "0", "-1", "0x7a69", "abc"} {
		if _, err := parseChainID(bad); err == nil {
			t.Errorf("%q: want an error", bad)
		}
	}
}
